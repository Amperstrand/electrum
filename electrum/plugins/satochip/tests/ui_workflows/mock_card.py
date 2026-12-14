"""
mock_card.py — MockCardConnector: a software model of pysatochip's CardConnector.

Replaces the pysatochip boundary so the Satochip plugin code runs for real
without any card, smartcard reader, pcscd or applet simulator.  The Electrum
plugin, keystore, wizard and Qt code paths are the real ones; only the object
that would otherwise speak APDU/CCID is swapped out.

Modelled card state machine
---------------------------
    BLANK --card_setup()--> INITIALIZED --card_bip32_import_seed()--> SEEDED
    SEEDED --5 wrong PINs--> PIN_BLOCKED --card_unblock_PIN()--> SEEDED
    any    --card_reset_factory_signal()--> BLANK

What is modelled
----------------
- PIN0/PUK0 try counters, PIN blocking and PUK unblocking, PIN change.
- BIP32 derivation and ECDSA/Schnorr signing from the imported seed, computed
  with Electrum's own BIP32Node — so xpubs and signatures are genuine and can
  be cross-checked against a software wallet.
- Card label get/set, 2FA key set/reset with the HMAC-SHA1 challenge format
  used by pysatochip's own test-suite, and 2FA rejection (SW=0x9C0B).
- Seed reset (protocol >= 16 only; older applets answer 0x6D00).

What is NOT modelled (and answers like an applet that lacks the feature)
------------------------------------------------------------------------
- The secure channel and the personalization certificate / PKI attestation.
- The authentikey derivation: a placeholder path is used (see AUTHENTIKEY_PATH).

Factory reset: a fresh mock IS a factory-fresh card.  card_reset_factory_signal()
answers the stepwise protocol (0xFF, remaining) ... (0xFF, 0x00); the physical
remove/reinsert between signals is played by simulate_unplug()/simulate_replug(),
which story_helpers calls at the points where a person would act.

Threading: the mock is a plain Python object that never blocks, apart from the
short daemon timers of simulate_unplug()/simulate_replug(); tests must not rely
on it to exercise timing behaviour.

Every public card_* call is appended to ``call_log`` as ``(monotonic_time,
method_name)`` — the storyboard renders it as the "card traffic" trace.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import threading
import time
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Sequence, Tuple

import electrum_ecc as ecc
from electrum_ecc import ecdsa_der_sig_from_r_and_s
from electrum.bip32 import BIP32Node, convert_bip32_intpath_to_strpath
from electrum.crypto import sha256d
from electrum.keystore import bip39_to_seed

from electrum.plugins.satochip.tests.story_helpers import (
    FACTORY_RESET_CYCLES,
    FACTORY_RESET_SIGNAL_MIN_VERSION,
    FACTORY_RESET_V3_MIN_VERSION,
)

try:
    from pysatochip.CardConnector import (
        CardNotPresentError,
        CardResetToFactoryError,
        CardSetupNotDoneError,
        PinBlockedError,
        PinRequiredError,
        UnexpectedSW12Error,
        UninitializedSeedError,
        UnsupportedFeatureError,
        WrongPinError,
    )
except ImportError:  # pragma: no cover - pysatochip is always present for the suites
    class CardNotPresentError(Exception):
        pass

    class CardResetToFactoryError(Exception):
        pass

    class CardSetupNotDoneError(Exception):
        pass

    class PinBlockedError(Exception):
        pass

    class PinRequiredError(Exception):
        pass

    class UnexpectedSW12Error(Exception):
        def __init__(self, message: str, sw1: int = 0, sw2: int = 0) -> None:
            super().__init__(message)
            self.sw1 = sw1
            self.sw2 = sw2

    class UninitializedSeedError(Exception):
        pass

    class UnsupportedFeatureError(Exception):
        pass

    class WrongPinError(Exception):
        def __init__(self, message: str, pin_left: int) -> None:
            super().__init__(message)
            self.pin_left = pin_left


try:
    # The real CardConnector hands out pubkeys of this class; so does the mock.
    from pysatochip.ecc import ECPubkey as CardECPubkey
except ImportError:  # pragma: no cover
    CardECPubkey = ecc.ECPubkey


# ---------------------------------------------------------------------------
# States and constants
# ---------------------------------------------------------------------------

STATE_BLANK = "BLANK"
STATE_INITIALIZED = "INITIALIZED"
STATE_SEEDED = "SEEDED"
STATE_PIN_BLOCKED = "PIN_BLOCKED"
ALL_STATES = (STATE_BLANK, STATE_INITIALIZED, STATE_SEEDED, STATE_PIN_BLOCKED)

SW_OK = (0x90, 0x00)
SW_SETUP_NOT_DONE = (0x9C, 0x04)
SW_OBJECT_NOT_FOUND = (0x9C, 0x05)
SW_PIN_REQUIRED = (0x9C, 0x06)
SW_OBJECT_EXISTS = (0x9C, 0x07)
SW_WRONG_2FA_MAC = (0x9C, 0x0B)
SW_PIN_BLOCKED = (0x9C, 0x0C)
SW_INS_NOT_SUPPORTED = (0x6D, 0x00)
SW_WRONG_DATA = (0x6A, 0x80)

# Placeholder: the real card derives the authentikey with its own scheme.
AUTHENTIKEY_PATH = "m/0'/0'"

TESTPIN = b"123456"
TESTPUK = b"12345678"
HUNGRY_MNEMONIC = (
    "hungry type amount worth cloth breeze "
    "capable absent more wear manual audit"
)

_KEYNBR_LAST_DERIVED = 0xFF


def msg_magic(message: bytes, altcoin: Optional[str] = None) -> bytes:
    """Same wire format as electrum.bitcoin.msg_magic / pysatochip.util.msg_magic."""
    length = len(message)
    if length < 0xFD:
        varint = bytes([length])
    elif length <= 0xFFFF:
        varint = b"\xfd" + length.to_bytes(2, "little")
    elif length <= 0xFFFFFFFF:
        varint = b"\xfe" + length.to_bytes(4, "little")
    else:
        varint = b"\xff" + length.to_bytes(8, "little")
    prefix = b"\x18Bitcoin Signed Message:\n" if altcoin is None else (
        b"\x18" + altcoin.encode("utf-8") + b" Signed Message:\n"
    )
    return prefix + varint + message


def bytepath_to_strpath(path: Sequence[int]) -> str:
    """Convert the card's wire format (4-byte big-endian ints) to 'm/84h/0h/0h'."""
    raw = bytes(path)
    if len(raw) % 4:
        raise UnexpectedSW12Error(
            "MockCardConnector: BIP32 path length must be a multiple of 4", *SW_WRONG_DATA
        )
    ints = [int.from_bytes(raw[i:i + 4], "big") for i in range(0, len(raw), 4)]
    return convert_bip32_intpath_to_strpath(ints)


# ---------------------------------------------------------------------------
# MockCardConnector
# ---------------------------------------------------------------------------

class MockCardConnector:
    """Software stand-in for pysatochip.CardConnector (see module docstring)."""

    def __init__(
        self,
        client: Any = None,
        loglevel: int = 0,
        *,
        state: str = STATE_SEEDED,
        pin: bytes = TESTPIN,
        puk: bytes = TESTPUK,
        mnemonic: str = HUNGRY_MNEMONIC,
        passphrase: str = "",
        protocol_version: int = 16,
        applet_version: Tuple[int, int] = (0, 1),
        label: str = "(none)",
        pin_tries_max: int = 5,
        puk_tries_max: int = 3,
        reset_removals: int = FACTORY_RESET_CYCLES,
    ) -> None:
        if state not in ALL_STATES:
            raise ValueError(f"unknown mock state {state!r}; expected one of {ALL_STATES}")
        self.client = client
        self.card_type = "Satochip"
        self.card_present = True
        self.cardservice = SimpleNamespace(
            connection=SimpleNamespace(transmit=self._transmit_stub)
        )
        self.cardmonitor = SimpleNamespace(deleteObserver=lambda observer: None)
        self.cardobserver = object()
        self.needs_secure_channel = True
        self.mode_factory_reset = False

        self.call_log: List[Tuple[float, str]] = []

        self._pin_value: Dict[int, List[int]] = {0: list(pin), 1: list(os.urandom(16))}
        self._puk_value: Dict[int, List[int]] = {0: list(puk), 1: list(os.urandom(16))}
        self._pin_cache: Dict[int, Optional[List[int]]] = {0: None, 1: None}
        self._pin_verified: Dict[int, bool] = {0: False, 1: False}
        self._pin_tries_max = {0: pin_tries_max, 1: 1}
        self._puk_tries_max = {0: puk_tries_max, 1: 1}
        self.pin_tries = dict(self._pin_tries_max)
        self.puk_tries = dict(self._puk_tries_max)

        self.protocol_version = int(protocol_version)
        self.applet_version = tuple(applet_version)
        self.needs_2FA = False
        self._2fa_key: Optional[bytes] = None
        self._label = label
        self._seed: Optional[bytes] = None
        self._root: Optional[BIP32Node] = None
        self._last_node: Optional[BIP32Node] = None
        self._nodes: Dict[bytes, BIP32Node] = {}
        self.parser: Optional[SimpleNamespace] = None
        # factory reset of applets 0.12 to 0.15: one signal per power cycle
        self.reset_removals = int(reset_removals)
        self._reset_remaining: Optional[int] = None
        self._signal_used = False

        self.state = state
        if state == STATE_PIN_BLOCKED:
            self.pin_tries[0] = 0
        if state in (STATE_SEEDED, STATE_PIN_BLOCKED):
            self._install_seed(bip39_to_seed(mnemonic, passphrase=passphrase))
        else:
            self.setup_done = state == STATE_INITIALIZED
            self.is_seeded = False

    # -- bookkeeping ---------------------------------------------------------

    def __repr__(self) -> str:
        return f"<MockCardConnector state={self.state} protocol={self.protocol_version}>"

    # Answered by the reader or the card manager, the applet never sees them,
    # so they do not disturb the factory-reset count.
    NOT_CARD_COMMANDS = frozenset(
        {"card_disconnect", "card_get_ATR", "card_get_CPLC", "card_get_IIN", "card_get_CIN"}
    )

    def _log(self, name: str) -> None:
        self.call_log.append((time.monotonic(), name))
        if (
            name.startswith("card_")
            and name != "card_reset_factory_signal"
            and name not in self.NOT_CARD_COMMANDS
        ):
            self._signal_used = True
            self._reset_remaining = None

    def _transmit_stub(self, apdu, *args):
        return (bytes(apdu), 0x90, 0x00)

    def _install_seed(self, seed: bytes) -> None:
        self._seed = bytes(seed)
        self._root = BIP32Node.from_rootseed(self._seed, xtype="standard")
        node = self._root.subkey_at_private_derivation(AUTHENTIKEY_PATH)
        pubkey = CardECPubkey(node.eckey.get_public_key_bytes(compressed=True))
        self.parser = SimpleNamespace(
            authentikey_coordx=pubkey.get_public_key_bytes(compressed=True)[1:],
            authentikey=pubkey,
        )
        self.is_seeded = True
        self.setup_done = True
        self._nodes.clear()
        self._last_node = None

    def _factory_reset(self) -> None:
        self.state = STATE_BLANK
        self.setup_done = False
        self.is_seeded = False
        self._seed = self._root = self._last_node = None
        self._nodes.clear()
        self.parser = None
        self._label = "(none)"
        self._2fa_key = None
        self.needs_2FA = False
        self._reset_remaining = None
        self._signal_used = True
        for pin_id in (0, 1):
            self._pin_cache[pin_id] = None
            self._pin_verified[pin_id] = False
        self.pin_tries = dict(self._pin_tries_max)
        self.puk_tries = dict(self._puk_tries_max)

    def _require_setup(self) -> None:
        if self.state == STATE_BLANK:
            raise CardSetupNotDoneError("Card setup not done!")

    def _require_pin(self) -> None:
        self._require_setup()
        if self.state == STATE_PIN_BLOCKED:
            raise PinBlockedError(
                "Too many failed attempts! Your device has been blocked! "
                "You need your PUK code to unblock it."
            )
        if not self._pin_verified.get(0):
            self._pin_cache[0] = None
            raise PinRequiredError("Device cannot be unlocked without PIN code!")

    def _require_seed(self) -> None:
        if not self.is_seeded or self._root is None:
            raise UninitializedSeedError("Seed not initialized on card!")

    # -- status / connection -------------------------------------------------

    def card_get_status(self):
        self._log("card_get_status")
        self.setup_done = self.state != STATE_BLANK
        self.is_seeded = self.state in (STATE_SEEDED, STATE_PIN_BLOCKED)
        status = {
            "protocol_major_version": 0,
            "protocol_minor_version": self.protocol_version,
            "applet_major_version": self.applet_version[0],
            "applet_minor_version": self.applet_version[1],
            "protocol_version": self.protocol_version,
            "PIN0_remaining_tries": self.pin_tries[0],
            "PUK0_remaining_tries": self.puk_tries[0],
            "PIN1_remaining_tries": self.pin_tries[1],
            "PUK1_remaining_tries": self.puk_tries[1],
            "needs2FA": self.needs_2FA,
            "is_seeded": self.is_seeded,
            "setup_done": self.setup_done,
            "needs_secure_channel": True,
            "nfc_policy": 0,
            "feature_schnorr_policy": 0,
            "feature_nostr_policy": 0,
            "feature_liquid_policy": 0,
        }
        return ([], SW_OK[0], SW_OK[1], status)

    def card_disconnect(self):
        self._log("card_disconnect")
        return ([], SW_OK[0], SW_OK[1])

    def card_initiate_secure_channel(self):
        self._log("card_initiate_secure_channel")
        return ([], SW_OK[0], SW_OK[1])

    def set_mode_factory_reset(self, flag: bool) -> None:
        self.mode_factory_reset = bool(flag)

    def card_get_ATR(self):
        self._log("card_get_ATR")
        return bytearray.fromhex("3B858131FE458073C8211084")

    def card_get_CPLC(self):
        self._log("card_get_CPLC")
        return ([0x9A, 0x04, 0x06, 0x01], SW_OK[0], SW_OK[1])

    def card_get_IIN(self):
        self._log("card_get_IIN")
        return ([0x44, 0x00, 0x00, 0x00], SW_OK[0], SW_OK[1])

    def card_get_CIN(self):
        self._log("card_get_CIN")
        return ([0x00, 0x00, 0x00, 0x00], SW_OK[0], SW_OK[1])

    def card_verify_authenticity(self, backend: str = "auto"):
        """A mock carries no personalization certificate, so it is simply unverified."""
        self._log("card_verify_authenticity")
        return (False, "MockCardConnector has no personalization certificate", SW_OK[0], SW_OK[1])

    def card_challenge_response_pki(self, pubkey):
        raise UnexpectedSW12Error("MockCardConnector: PKI challenge-response is not modelled", *SW_INS_NOT_SUPPORTED)

    def card_crypt_transaction_2FA(self, msg, is_encrypt: bool = True):
        raise UnexpectedSW12Error("MockCardConnector: 2FA-encrypted transactions are not modelled", *SW_INS_NOT_SUPPORTED)

    # -- PIN / PUK -----------------------------------------------------------

    def set_pin(self, pin_id: int, pin_value: Optional[Sequence[int]]) -> None:
        self._pin_cache[pin_id] = list(pin_value) if pin_value else None

    def card_verify_PIN_simple(self, pin: Optional[Sequence[int]] = None, pin_id: int = 0):
        self._log("card_verify_PIN_simple")
        self._require_setup()
        if self.state == STATE_PIN_BLOCKED:
            self._pin_cache[pin_id] = None
            raise PinBlockedError(
                "Too many failed attempts! Your device has been blocked! "
                "You need your PUK code to unblock it."
            )
        pin = list(pin) if pin is not None else self._pin_cache.get(pin_id)
        if not pin:
            self._pin_cache[pin_id] = None
            raise PinRequiredError("Device cannot be unlocked without PIN code!")
        if pin == self._pin_value[pin_id]:
            self.pin_tries[pin_id] = self._pin_tries_max[pin_id]
            self._pin_verified[pin_id] = True
            self._pin_cache[pin_id] = pin
            return ([], SW_OK[0], SW_OK[1])
        self.pin_tries[pin_id] -= 1
        self._pin_verified[pin_id] = False
        self._pin_cache[pin_id] = None
        if self.pin_tries[pin_id] == 0:
            # As on the real applet: the last wrong PIN still answers "wrong
            # PIN, 0 tries left" (0x9C00); the block (0x9C0C) shows from the
            # next attempt on.
            self.state = STATE_PIN_BLOCKED
        raise WrongPinError(
            f"Wrong PIN (tries remaining: {self.pin_tries[pin_id]})",
            self.pin_tries[pin_id],
        )

    def card_verify_PIN(self, pin=None):
        self._log("card_verify_PIN")
        return self.card_verify_PIN_simple(pin if pin is not None else self._pin_cache.get(0))

    def card_change_PIN(self, pin_nbr: int, old_pin: Sequence[int], new_pin: Sequence[int]):
        self._log("card_change_PIN")
        self._require_pin()
        if list(old_pin) != self._pin_value[pin_nbr]:
            self.pin_tries[pin_nbr] -= 1
            raise WrongPinError(f"Wrong PIN (tries remaining: {self.pin_tries[pin_nbr]})", self.pin_tries[pin_nbr])
        if not 4 <= len(new_pin) <= 16:
            return ([], SW_WRONG_DATA[0], SW_WRONG_DATA[1])
        self._pin_value[pin_nbr] = list(new_pin)
        self._pin_cache[pin_nbr] = None
        self._pin_verified[pin_nbr] = False
        return ([], SW_OK[0], SW_OK[1])

    def card_unblock_PIN(self, pin_nbr: int, ublk: Sequence[int], new_pin: Optional[Sequence[int]] = None):
        self._log("card_unblock_PIN")
        if pin_nbr != 0 or self.state != STATE_PIN_BLOCKED:
            return ([], SW_WRONG_DATA[0], SW_WRONG_DATA[1])
        if list(ublk) != self._puk_value[pin_nbr]:
            self.puk_tries[pin_nbr] -= 1
            if self.puk_tries[pin_nbr] == 0:
                raise PinBlockedError("PUK exhausted: the card is permanently locked.")
            raise WrongPinError(f"Wrong PUK (tries remaining: {self.puk_tries[pin_nbr]})", self.puk_tries[pin_nbr])
        self._pin_value[pin_nbr] = list(new_pin) if new_pin is not None else list(self._pin_value[pin_nbr])
        self.pin_tries[pin_nbr] = self._pin_tries_max[pin_nbr]
        self.puk_tries[pin_nbr] = self._puk_tries_max[pin_nbr]
        self._pin_verified[pin_nbr] = False
        self._pin_cache[pin_nbr] = None
        self.state = STATE_SEEDED if self.is_seeded else STATE_INITIALIZED
        return ([], SW_OK[0], SW_OK[1])

    # -- setup / seed --------------------------------------------------------

    def card_setup(
        self,
        pin_tries_0, ublk_tries_0, pin_0, ublk_0,
        pin_tries_1, ublk_tries_1, pin_1, ublk_1,
        secmemsize, memsize,
        create_object_ACL, create_key_ACL, create_pin_ACL,
    ):
        self._log("card_setup")
        if self.state != STATE_BLANK:
            return ([], SW_OBJECT_EXISTS[0], SW_OBJECT_EXISTS[1])
        for value in (pin_0, pin_1):
            if not 4 <= len(value) <= 16:
                return ([], SW_WRONG_DATA[0], SW_WRONG_DATA[1])
        self._pin_value = {0: list(pin_0), 1: list(pin_1)}
        self._puk_value = {0: list(ublk_0), 1: list(ublk_1)}
        self._pin_tries_max = {0: int(pin_tries_0), 1: int(pin_tries_1)}
        self._puk_tries_max = {0: int(ublk_tries_0), 1: int(ublk_tries_1)}
        self.pin_tries = dict(self._pin_tries_max)
        self.puk_tries = dict(self._puk_tries_max)
        self.state = STATE_INITIALIZED
        self.setup_done = True
        self.is_seeded = False
        # The setup command is only accepted on a blank card and authenticates
        # the session: on a real card a seed import may follow it directly.
        self._pin_verified[0] = True
        return ([], SW_OK[0], SW_OK[1])

    def card_bip32_import_seed(self, seed: Sequence[int], authentikey_params=None):
        self._log("card_bip32_import_seed")
        self._require_pin()
        if self.is_seeded:
            return ([], SW_OBJECT_EXISTS[0], SW_OBJECT_EXISTS[1])
        seed_bytes = bytes(seed)
        if len(seed_bytes) not in (16, 32, 64):
            return ([], SW_WRONG_DATA[0], SW_WRONG_DATA[1])
        self._install_seed(seed_bytes)
        self.state = STATE_SEEDED
        return self.parser.authentikey

    def card_reset_seed(self, pin: Optional[Sequence[int]] = None, hmac=[]):  # noqa: A002, B006 - pysatochip signature
        self._log("card_reset_seed")
        if self.protocol_version < 16:
            return ([], SW_INS_NOT_SUPPORTED[0], SW_INS_NOT_SUPPORTED[1])
        self._require_pin()
        self._seed = self._root = self._last_node = None
        self._nodes.clear()
        self.parser = None
        self.is_seeded = False
        self.state = STATE_INITIALIZED
        return ([], SW_OK[0], SW_OK[1])

    def card_export_authentikey(self):
        self._log("card_export_authentikey")
        self._require_pin()
        if not self.is_seeded or self.parser is None:
            raise UnexpectedSW12Error("Error: authentikey not found!", *SW_OBJECT_NOT_FOUND)
        return self.parser.authentikey

    def card_reset_factory_signal(self):
        """One step of the factory reset of applets 0.12 to 0.15.

        The card counts power cycles, not signals: the first signal after a
        power cycle brings the count down and is answered (0xFF, power cycles
        left); a second signal in the same power cycle, or any other command,
        makes the card lose count (0xFF, 0xFF).  The signal of the last power
        cycle erases everything and is answered (0xFF, 0x00).  The removal and
        reinsertion itself is played by simulate_unplug()/simulate_replug()
        on the test's request.  Older applets do not know the signal.
        """
        self._log("card_reset_factory_signal")
        if not FACTORY_RESET_SIGNAL_MIN_VERSION <= self.protocol_version < FACTORY_RESET_V3_MIN_VERSION:
            return ([], SW_INS_NOT_SUPPORTED[0], SW_INS_NOT_SUPPORTED[1])
        if self._reset_remaining is None:
            self._reset_remaining = self.reset_removals
        if self._signal_used:
            self._reset_remaining = None
            return ([], 0xFF, 0xFF)
        self._signal_used = True
        self._reset_remaining -= 1
        if self._reset_remaining == 0:
            self._factory_reset()
            return ([], 0xFF, 0x00)
        return ([], 0xFF, self._reset_remaining)

    def card_reset_factory_v3(self):
        """Factory reset of applets from 0.16 on: one command, nothing to remove."""
        self._log("card_reset_factory_v3")
        if self.protocol_version < FACTORY_RESET_V3_MIN_VERSION:
            raise UnsupportedFeatureError()
        self._require_setup()
        self._factory_reset()
        return ([], SW_OK[0], SW_OK[1])

    # -- virtual operator ----------------------------------------------------

    def simulate_unplug(self, delay: float = 0.8) -> None:
        """The card disappears from the reader after ``delay`` seconds."""
        self._schedule_presence(False, delay)

    def simulate_replug(self, delay: float = 1.2) -> None:
        """The card reappears in the reader after ``delay`` seconds."""
        self._schedule_presence(True, delay)

    def _schedule_presence(self, present: bool, delay: float) -> None:
        action = "replug" if present else "unplug"
        timer = threading.Timer(max(0.0, delay), self._set_present, args=(present,))
        timer.daemon = True
        timer.start()
        self._log("simulate_%s" % action)

    def _set_present(self, present: bool) -> None:
        self.card_present = present
        if present:
            self._signal_used = False

    # -- BIP32 / signing -----------------------------------------------------

    def card_bip32_get_extendedkey(self, path: Sequence[int], sid=None, option_flags: int = 64):
        self._log("card_bip32_get_extendedkey")
        self._require_pin()
        self._require_seed()
        node = self._root.subkey_at_private_derivation(bytepath_to_strpath(path))
        pubkey = CardECPubkey(node.eckey.get_public_key_bytes(compressed=True))
        self._last_node = node
        self._nodes[pubkey.get_public_key_bytes(compressed=True)] = node
        return (pubkey, node.chaincode)

    def _node_for(self, keynbr: int, pubkey: Any = None) -> BIP32Node:
        if keynbr == _KEYNBR_LAST_DERIVED:
            node = None
            if pubkey is not None:
                try:
                    node = self._nodes.get(pubkey.get_public_key_bytes(compressed=True))
                except Exception:
                    node = None
            node = node or self._last_node
            if node is not None:
                return node
        raise UnexpectedSW12Error(
            "MockCardConnector: only keynbr 0xFF (last derived key) is modelled",
            *SW_WRONG_DATA,
        )

    def _check_2fa(self, challenge: bytes, chalresponse: Sequence[int]) -> bool:
        if not self.needs_2FA or self._2fa_key is None:
            return True
        expected = hmac.new(self._2fa_key, challenge, hashlib.sha1).digest()
        return bytes(chalresponse) == expected

    @staticmethod
    def _hash_challenge(txhash: bytes) -> bytes:
        """2FA challenge for signing a hash (ins 0x7A): the hash, then 32 bytes of 0xCC."""
        return bytes(txhash) + b"\xCC" * 32

    def card_sign_message(self, keynbr: int, pubkey: Any, message, hmac=b"", altcoin=None):  # noqa: A002 - pysatochip keyword
        # As pysatochip 0.18.x: the message hash is computed client-side and
        # signed with the SignTransactionHash command (ins 0x7A); the dedicated
        # SignMessage command is deprecated since applet v0.16-0.0.
        self._log("card_sign_message")
        message = message.encode("utf-8") if isinstance(message, str) else bytes(message)
        hash32 = sha256d(msg_magic(message, altcoin))
        response, sw1, sw2 = self.card_sign_transaction_hash(
            keynbr, list(hash32), list(hmac) if hmac else None
        )
        if (sw1, sw2) != SW_OK:
            return (response, sw1, sw2, b"")
        sig = self._node_for(keynbr, pubkey).eckey.ecdsa_sign_recoverable(hash32, is_compressed=True)
        return (response, sw1, sw2, bytearray(sig))

    def card_parse_transaction(self, transaction: bytes, is_segwit: bool = False):
        self._log("card_parse_transaction")
        self._require_pin()
        txhash = sha256d(bytes(transaction))
        return ([], SW_OK[0], SW_OK[1], list(txhash), self.needs_2FA)

    def card_sign_transaction(self, keynbr: int, txhash: Sequence[int], chalresponse: Optional[Sequence[int]] = None):
        self._log("card_sign_transaction")
        self._require_pin()
        if not self._check_2fa(self._hash_challenge(bytes(txhash)), chalresponse or b""):
            return (b"", SW_WRONG_2FA_MAC[0], SW_WRONG_2FA_MAC[1])
        node = self._node_for(keynbr)
        # The card answers a transaction hash with a DER signature; electrum_ecc
        # signs into a compact sig64 unless told otherwise.
        sig = node.eckey.ecdsa_sign(bytes(txhash), sigencode=ecdsa_der_sig_from_r_and_s)
        return (bytearray(sig), SW_OK[0], SW_OK[1])

    def card_sign_transaction_hash(self, keynbr: int, txhash: Sequence[int], chalresponse: Optional[Sequence[int]] = None):
        self._log("card_sign_transaction_hash")
        return self.card_sign_transaction(keynbr, txhash, chalresponse)

    def card_sign_schnorr_hash(self, keynbr: int, txhash: Sequence[int], chalresponse: Optional[Sequence[int]] = None):
        self._log("card_sign_schnorr_hash")
        if self.protocol_version < 14:
            return (b"", SW_INS_NOT_SUPPORTED[0], SW_INS_NOT_SUPPORTED[1])
        self._require_pin()
        if not self._check_2fa(self._hash_challenge(bytes(txhash)), chalresponse or b""):
            return (b"", SW_WRONG_2FA_MAC[0], SW_WRONG_2FA_MAC[1])
        sig = self._node_for(keynbr).eckey.schnorr_sign(bytes(txhash))
        return (bytearray(sig), SW_OK[0], SW_OK[1])

    # -- label / 2FA ---------------------------------------------------------

    def card_get_label(self):
        self._log("card_get_label")
        if self.protocol_version < 12:
            return ([], SW_INS_NOT_SUPPORTED[0], SW_INS_NOT_SUPPORTED[1], "")
        return ([], SW_OK[0], SW_OK[1], self._label)

    def card_set_label(self, label: str):
        self._log("card_set_label")
        if self.protocol_version < 12:
            return ([], SW_INS_NOT_SUPPORTED[0], SW_INS_NOT_SUPPORTED[1])
        self._require_pin()
        self._label = str(label)
        return ([], SW_OK[0], SW_OK[1])

    def card_set_2FA_key(self, hmacsha160_key: Sequence[int], amount_limit: int = 0):
        self._log("card_set_2FA_key")
        self._require_pin()
        self._2fa_key = bytes(hmacsha160_key)
        self.needs_2FA = True
        return ([], SW_OK[0], SW_OK[1])

    def card_reset_2FA_key(self, chalresponse: Sequence[int]):
        self._log("card_reset_2FA_key")
        if not self.needs_2FA or self._2fa_key is None:
            return ([], SW_OK[0], SW_OK[1])
        challenge = bytes.fromhex(self.id_2FA() + "AA" * 44)
        if not self._check_2fa(challenge, chalresponse):
            return ([], SW_WRONG_2FA_MAC[0], SW_WRONG_2FA_MAC[1])
        self._2fa_key = None
        self.needs_2FA = False
        return ([], SW_OK[0], SW_OK[1])

    def id_2FA(self) -> str:
        if self._2fa_key is None:
            raise UnexpectedSW12Error("Error: 2FA not initialized!", *SW_OBJECT_NOT_FOUND)
        return hmac.new(self._2fa_key, b"id_2FA", hashlib.sha1).hexdigest()


class MockCardConnectorFactory:
    """Creates mocks by card-state name, e.g. MockCardConnectorFactory.create("SEEDED")."""

    _ALIASES = {
        "FACTORY_RESET": STATE_BLANK,
        "FRESH": STATE_BLANK,
        STATE_BLANK: STATE_BLANK,
        STATE_INITIALIZED: STATE_INITIALIZED,
        "SETUP_NOT_SEEDED": STATE_INITIALIZED,
        STATE_SEEDED: STATE_SEEDED,
        STATE_PIN_BLOCKED: STATE_PIN_BLOCKED,
        "BLOCKED": STATE_PIN_BLOCKED,
    }

    @classmethod
    def create(cls, state: str = STATE_SEEDED, **overrides: Any) -> MockCardConnector:
        try:
            resolved = cls._ALIASES[state.upper()]
        except KeyError:
            raise ValueError(
                f"unknown mock state {state!r}; expected one of {sorted(set(cls._ALIASES.values()))}"
            ) from None
        # SATOCHIP_MOCK_PROTOCOL_VERSION makes the mock play another applet
        # version for a whole run, e.g. 14 for applet 0.14-x.
        overrides.setdefault(
            "protocol_version", int(os.environ.get("SATOCHIP_MOCK_PROTOCOL_VERSION", "16"))
        )
        return MockCardConnector(state=resolved, **overrides)

    @staticmethod
    def states() -> Tuple[str, ...]:
        return ALL_STATES
