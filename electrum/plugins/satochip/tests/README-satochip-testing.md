# Satochip Testing Guide

This directory contains the Satochip plugin test suite for Electrum, covering
three tiers: **unit tests** (mocked), **integration tests** (physical card),
and **destructive tests** (card-state-altering operations).

---

## Quick Start

```bash
# Tier 1: Unit tests (no hardware needed)
python3 -m pytest -v electrum/plugins/satochip/tests/test_satochip_plugin.py

# Tier 2: Integration tests (requires card via pcscd)
PCSCLITE_CSOCK_NAME=/tmp/pcscd-remote.comm \
DYLD_LIBRARY_PATH=/tmp:$DYLD_LIBRARY_PATH \
python3 -m pytest -v electrum/plugins/satochip/tests/test_satochip_integration.py -s

# Tier 3: Destructive tests (card setup, PIN exhaustion, etc.)
PCSCLITE_CSOCK_NAME=/tmp/pcscd-remote.comm \
DYLD_LIBRARY_PATH=/tmp:$DYLD_LIBRARY_PATH \
SATOCHIP_OBSERVE_GUI=1 \
python3 -m pytest -v electrum/plugins/satochip/tests/test_satochip_integration.py \
  --allow-destructive-card-tests -s

# Tier 4: User story lifecycle suite (ordered, requires card + runner script)
./scripts/run_user_stories.sh

# No card at all: the real applet in a simulator, destructive tiers included
eval "$(bash scripts/satochip_sim.sh env)"   # see "Emulated Applets" below

---

## Test Tiers

### Tier 1: Unit Tests (`test_satochip_plugin.py`)

86 mock-based tests covering Electrum-side logic with no hardware:

- **Client logic** — PIN flows, error mapping, label derivation, timeout handling
- **Keystore** — message signing, transaction signing (ECDSA + Schnorr), 2FA paths
- **Plugin** — device detection, wizard entry points, xpub retrieval, factory reset
- **Edge cases** — card-not-present, PIN blocked, preimage mismatch, coinbase rejection

```bash
python3 -m pytest -v electrum/plugins/satochip/tests/test_satochip_plugin.py -s
```

### Tier 2: Integration Tests (`test_satochip_integration.py`)

Hardware-in-the-loop tests against a physical Satochip card. Auto-skipped if no
pcscd socket is detected. Read-only operations that don't alter card state.

Markers:
- `@pytest.mark.integration` — requires pcscd socket
- `@pytest.mark.requires_card` — requires card present in reader

```bash
PCSCLITE_CSOCK_NAME=/tmp/pcscd-remote.comm \
DYLD_LIBRARY_PATH=/tmp:$DYLD_LIBRARY_PATH \
python3 -m pytest -v electrum/plugins/satochip/tests/test_satochip_integration.py -s
```

### Tier 3: Destructive Tests (opt-in)

Tests that modify card state (PIN exhaustion, card setup, seed import). Require
the `--allow-destructive-card-tests` CLI flag. **These operations cannot be
undone without a factory reset.**

Marker: `@pytest.mark.destructive_card`

Current destructive test classes:
- **`TestPinBlockWorkflow`** — Enters wrong PIN 5 times, observes `WrongPinError` →
  `PinBlockedError` progression, attempts PUK recovery.
  ⚠ Requires card set up with known `TESTPUK = b'12345678'`.
- **`TestWalletSetupAndSign`** — Full lifecycle: blank card → setup → seed import →
  xpub derivation → message signing → hash signing.
  Uses mnemonic: `hungry type amount worth cloth breeze capable absent more wear manual audit`

```bash
PCSCLITE_CSOCK_NAME=/tmp/pcscd-remote.comm \
DYLD_LIBRARY_PATH=/tmp:$DYLD_LIBRARY_PATH \
SATOCHIP_OBSERVE_GUI=1 \
python3 -m pytest -v electrum/plugins/satochip/tests/test_satochip_integration.py::TestWalletSetupAndSign \
  --allow-destructive-card-tests -s
```

---

### Tier 4: User Story Lifecycle Suite (`test_satochip_user_stories.py`)

Ordered, hardware-in-the-loop user story tests that exercise the card's full
lifecycle in dependency order. Requires `--run-user-stories` and
`--allow-destructive-card-tests` flags plus a physical card.

See [User Story Test Suite](#user-story-test-suite) below for full details.

---

## Remote Card Reader Setup (SSH Tunnel)

The Satochip card reader is connected to a remote machine (e.g., Raspberry Pi)
and accessed via an SSH tunnel to the pcscd Unix socket.

### 1. Set up the SSH tunnel

```bash
# One-shot tunnel to the remote pcscd daemon
ssh -f -N -L /tmp/pcscd-remote.comm:/run/pcscd/pcscd.comm root@192.168.13.202
```

Or use the provided script:

```bash
./scripts/setup_remote_pcscd.sh
```

### 2. Verify connectivity

```bash
PCSCLITE_CSOCK_NAME=/tmp/pcscd-remote.comm \
DYLD_LIBRARY_PATH=/tmp:$DYLD_LIBRARY_PATH \
python3 -c "
from smartcard.System import readers
r = readers()
print(f'Readers: {len(r)}')
for reader in r:
    print(f'  {reader}')
    conn = reader.createConnection()
    conn.connect()
    print(f'    Card present: YES')
    conn.disconnect()
"
```

### 3. Socket auto-detection

`conftest.py` automatically detects pcscd sockets in this order:
1. `PCSCLITE_CSOCK_NAME` environment variable
2. `/tmp/pcscd-smoke.comm`
3. `/run/pcscd/pcscd.comm`

Integration tests are skipped if no socket is found.

---

## Emulated Applets

The real applet code, compiled, running in jCardSim on the simulator host. The
tests talk to it through pcscd exactly as to a real card, and its power can be
switched, so the destructive tiers and Story 0 run unattended.

```bash
export SATOCHIP_SIM_SSH=<user@host with specter-javacard and java>
export SATOCHIP_PYTHON=<venv>/bin/python

bash scripts/satochip_sim.sh versions            # applet versions with compiled classes
bash scripts/satochip_sim.sh up v0.14-0.2        # tunnel, simulator, pcscd in a container
eval "$(bash scripts/satochip_sim.sh env)"       # exports PCSCLITE_CSOCK_NAME and SATOCHIP_SIM_CONTROL
python3 -m pytest electrum/plugins/satochip/tests/test_satochip_integration.py \
    --allow-destructive-card-tests

bash scripts/satochip_sim.sh switch v0.16-0.1    # another applet, on a fresh card
bash scripts/satochip_sim.sh power cycle         # what removing and reinserting the card does
bash scripts/satochip_sim.sh down
```

The pcscd started by the script sees only the emulated reader, so a run
against its socket cannot reach a real card; `env` says nothing when nothing
is up.

All versions one after the other, stories and integration suite each, with
junit XML and a summary table:

```bash
scripts/run_satochip_matrix.sh                     # every version with classes
scripts/run_satochip_matrix.sh v0.14-0.2 0.12      # only these
scripts/run_satochip_matrix.sh --outdir DIR --skip-stories
cat <outdir>/summary.txt
```

**Supported versions.** The earliest applet the plugin supports is 0.12; older
ones do not even report whether they hold a seed (a blank one answers the
status request with "setup not done" instead of its version). The card fixture
of the integration suite and Story 0 skip everything below 0.12 with that
reason.

Matrix of 2026-12-14, pass/fail/skip:

| Applet | Stories | Integration suite |
|--------|---------|-------------------|
| 0.16-0.1 | 4/0/0 | 155/0/16 |
| 0.15-0.1, 0.15-0.0, 0.14-0.2, 0.14-0.1 | 4/0/0 | 144/0/27 |
| 0.12 | 4/0/0 | 145/0/26 |
| 0.11, 0.10-0.4, 0.10-0.1, 0.9-0.1, 0.8-0.1, 0.7-0.2, 0.7-0.1, 0.6-0.3 | 0/0/4 | 17/0/154 |

So six of the 14 versions with compiled classes are supported; tests for a
feature an applet does not have yet skip by version. The 17 passes below 0.12
are the tests of the integration module that need no card. A skipped test is
no evidence: read the reasons (`-rs`).

**Clearing the seed.** `card_reset_seed()` exists from applet 0.8 on, but must
not be used before 0.16: there it also clears the secp256k1 parameters of the
key the applet derives with, and importing a seed does not set them again, so
every derivation fails afterwards (SW `0002`) until the card is reset to
factory. Applet 0.16 sets the parameters again right after clearing them. The
suite therefore clears seeds through `clear_seed()`: `card_reset_seed()` from
0.16 on, a factory reset and a new setup before. The GUI refuses "reset seed"
on these applets (`SatochipPlugin.MIN_RESET_SEED_VERSION`).

## Safety Gates

| Gate | Mechanism | Purpose |
|---|---|---|
| No pcscd socket | `has_remote_pcscd()` → `pytest.skip()` | Skip integration tests without hardware |
| No card in reader | `can_detect_card()` → `pytest.skip()` | Skip if reader present but card absent |
| Destructive ops | `--allow-destructive-card-tests` flag | Prevent accidental card state changes |
| PUK preflight | `TestPinBlockWorkflow` checks `PUK0_remaining_tries` | Skip if PUK already exhausted |

---

## GUI Observer Mode

Set `SATOCHIP_OBSERVE_GUI=1` to enable a live Qt status window during tests.
This allows you to:

- Watch test progress in real time as a user would
- Capture screenshots at each test step
- Spot visual glitches not caught in headless mode

Screenshots are saved to the test's artifact directory under `screenshots/`.

```bash
SATOCHIP_OBSERVE_GUI=1 python3 -m pytest -v ... -s
```

### Visual stories: screenshots, recordings, storyboards

With `SATOCHIP_OBSERVE_GUI=1`, each captioned step is rendered offscreen (no X
server needed: `QT_QPA_PLATFORM=offscreen`) as one image of every visible
window — the Electrum wizard or dialog next to the observer — and collected
into a storyboard:

```
<artifact root>/<story>/
  screenshots/          # one composite per step + index.jsonl
  storyboard.html       # filmstrip: caption, screenshot and events of each step
  frames/               # only with SATOCHIP_RECORD_SCREEN=1
  storyboard.mp4
  storyboard.gif
```

| Switch | Effect |
| --- | --- |
| `SATOCHIP_OBSERVE_GUI=1` | composites + `storyboard.html` |
| `SATOCHIP_RECORD_SCREEN=1` | additionally `storyboard.mp4` / `.gif`, timed as run (needs `ffmpeg`) |
| `SATOCHIP_ARTIFACT_DIR=<dir>` | where the artifact roots go (default: pytest's tmp dir) |
| `--use-mock-card` | run against `ui_workflows/mock_card.py`: no card and no pcscd, card removals are simulated |
| `SATOCHIP_MOCK_PROTOCOL_VERSION=14` | the applet version the mock card behaves as (default: 16) |
| `SATOCHIP_SIM_CONTROL=host:port` | power control of an emulated card, exported by `scripts/satochip_sim.sh env`: the tests remove and reinsert the card themselves, so Story 0 also runs headless |
| `SATOCHIP_ASSUME_FACTORY_RESET=1` | Story 0 only verifies that the card is blank instead of resetting it (for a real card that shall stay as it is) |

The observer also shows a **card panel**: the card's cached state (setup,
seed, protocol, 2FA, PIN0/PUK0 tries) and the last card calls with their
status word or error. It only reads what the tests exchange anyway and never
sends anything itself.

`scripts/run_user_stories_visual.sh` runs the story suite with all of this on.
It is mock mode by default and does not touch a real reader unless asked:

```bash
bash scripts/run_user_stories_visual.sh              # mock card, no hardware
bash scripts/run_user_stories_visual.sh --no-video   # screenshots + storyboard only
PCSCLITE_CSOCK_NAME=/run/pcscd/pcscd.comm \
  bash scripts/run_user_stories_visual.sh --real --list   # show the readers, run nothing
PCSCLITE_CSOCK_NAME=/run/pcscd/pcscd.comm \
  bash scripts/run_user_stories_visual.sh --real     # destructive: test card or simulator only
```

`--real` refuses to run when a reader matches `SATOCHIP_FORBID_READER`
(default: `Gemalto`).

---

## Artifacts

Each destructive test class produces artifacts in `tmp_path`:

```
<tmp_path>/
  <test_name>/
    <test_name>.jsonl          # Timestamped event log
    screenshots/
      step01_check_blank.png   # Screenshot per step
      step02_card_setup.png
      step03_import_seed.png
      ...
```

### JSONL Event Log

Each line is a JSON object with:
- `event` — event type (e.g., `card_setup`, `seed_import`, `message_sign`)
- `step` — sequential step number
- `timestamp` — Unix timestamp
- `status` — `"ok"` or error details
- Additional fields per event type (xpubs, signatures, SW codes, etc.)

---

## User Stories

### User Story 1: Wrong PIN Until Card Block

**Class:** `TestPinBlockWorkflow`

Tests the scenario where a user enters the wrong PIN repeatedly until the card
blocks, then recovers with the PUK code.

**Artifacts:** JSONL log showing PIN attempt → WrongPinError → PinBlockedError
progression, plus GUI screenshots.

### User Story 2: New Wallet Setup & Message Signing

**Class:** `TestWalletSetupAndSign`

Tests the full happy path: factory-reset card → card setup (PIN/PUK) → seed
import from BIP-39 mnemonic → xpub derivation at 3 BIP paths → message signing
→ ECDSA hash signing.

**Artifacts:** JSONL log with xpubs, signatures, and cross-check results, plus
GUI screenshots at each step.

---

## User Story Test Suite

The user story suite in `test_satochip_user_stories.py` tests the card's full
lifecycle as an ordered sequence. Each story runs in a fixed order and depends
on the previous story leaving the card in a known, well-defined state. This
mirrors how a real user interacts with the card: setup, normal use, PIN
exhaustion, and PUK recovery.

### Card State Machine

```
FACTORY_RESET ──(card_setup)──▶ INITIALIZED ──(import_seed)──▶ SEEDED
     ▲                                                            │
     │                                                    (5 wrong PINs)
     │                                                            ▼
     └──────────(factory reset)─────────── SEEDED ◀──(PUK recovery)── PIN_BLOCKED
```

### Story Order

| Order | Story | Class | Precondition | Postcondition |
|-------|-------|-------|-------------|---------------|
| 0 | Factory Reset | `TestStory0FactoryReset` | Any state | FACTORY_RESET |
| 1 | Wallet Setup & Sign | `TestStory1WalletSetupAndSign` | FACTORY_RESET | SEEDED |
| 2 | Wrong PIN Until Block | `TestStory2WrongPinUntilBlock` | SEEDED | PIN_BLOCKED |
| 3 | PUK Recovery & Verify | `TestStory3PukRecoveryAndVerify` | PIN_BLOCKED | SEEDED |

### How to Run

```bash
# Full suite with GUI observer
./scripts/run_user_stories.sh

# Headless (no GUI window)
./scripts/run_user_stories.sh --headless

# Single story only
./scripts/run_user_stories.sh --story 2

# Skip factory reset (if card already in known state)
./scripts/run_user_stories.sh --no-reset

# Or run directly with pytest:
PCSCLITE_CSOCK_NAME=/tmp/pcscd-remote.comm \
DYLD_LIBRARY_PATH=/tmp:$DYLD_LIBRARY_PATH \
SATOCHIP_OBSERVE_GUI=1 \
python3 -m pytest -v electrum/plugins/satochip/tests/test_satochip_user_stories.py \
  --run-user-stories --allow-destructive-card-tests -s
```

### Cascade Skip Pattern

If a story fails, all subsequent stories are automatically skipped. This
prevents destructive operations on a card in an unknown state. The mechanism
is a module-level `_cascade_skip` dict: each story sets
`_cascade_skip["story_N"] = "passed"` on success or
`_cascade_skip["story_N"] = "FAILED: reason"` on failure. The next story
checks the dict at its start and calls `pytest.skip()` if the prerequisite
didn't pass.

⚠ **Never run Story 2 or Story 3 in isolation** without first confirming the
card is in the expected precondition state.

### Artifacts

Each story produces a dedicated artifact directory under pytest's `tmp_path`:

```
<tmp_path>/
  story-1-wallet-setup-and-sign/
    story-1-wallet-setup-and-sign.jsonl   # Timestamped event log
    screenshots/
      step01_check_blank.png
      step02_card_setup.png
      step03_import_seed.png
      ...
  story-2-wrong-pin-until-block/
    story-2-wrong-pin-until-block.jsonl
    screenshots/
      ...
```

JSONL event fields match the format described in the [Artifacts](#artifacts) section above.

### How to Add a New Story

1. Create a new test class in `test_satochip_user_stories.py` following the
   existing class structure.
2. Add `@pytest.mark.order(N)` (next number in sequence) to the class.
3. At the start of the test method, check `_cascade_skip` for the prerequisite
   story and call `pytest.skip()` if it didn't pass.
4. Set up artifacts with `StoryArtifacts` and the observer with
   `create_gui_observer()` from `story_helpers.py`.
5. Use `set_status()` and `record_event()` throughout for logging and
   screenshots.
6. Call `require_card_state()` to assert (and skip) based on card state.
7. On success, set `_cascade_skip["story_N"] = "passed"`. On any failure
   path, set `_cascade_skip["story_N"] = "FAILED: reason"` before calling
   `pytest.fail()`.
8. Update the Story Order table above and the [Adding New User Stories](#adding-new-user-stories)
   section.

---

## Test Constants

| Constant | Value | Usage |
|---|---|---|
| `TESTPIN` | `b'123456'` | Default PIN for test card |
| `TESTPUK` | `b'12345678'` | Default PUK for test card |
| `HUNGRY_MNEMONIC` | `hungry type amount worth cloth breeze capable absent more wear manual audit` | BIP-39 seed for wallet setup test |
| `pin_tries_0` | `0x05` | 5 wrong PIN attempts before block |
| `ublk_tries_0` | `0x01` | 1 wrong PUK attempt before permanent brick |

---

## Adding New User Stories

1. Create a new test class in `test_satochip_user_stories.py` (for ordered lifecycle stories)
   or `test_satochip_integration.py` (for standalone destructive tests)
2. Mark with `@pytest.mark.destructive_card` if it changes card state
3. Use the `_set_status()` / `_record()` pattern for logging and screenshots
4. Document the user story in this README
5. Run with `--allow-destructive-card-tests` and `SATOCHIP_OBSERVE_GUI=1`

---

## Mapping to Upstream `pysatochip` Hardware Tests

Upstream references:
- `Toporin/pysatochip/test_satochip.py`
- `Toporin/pysatochip/test_seedkeeper.py`

| Behavior | Upstream | Here |
|---|---|---|
| PIN verification & failures | PIN checks and failure status | `verify_PIN()` branches + `TestPinBlockWorkflow` |
| BIP32 / xpub derivation | BIP32 vector derivations | Plugin path conversion + `TestWalletSetupAndSign` xpub cross-check |
| Message signing | `card_sign_message()` ± 2FA | Keystore sign path + `TestWalletSetupAndSign` live signing |
| Transaction signing | Card signing + status-word handling | ECDSA/Schnorr paths in unit tests + `TestWalletSetupAndSign` hash signing |
| Card setup | `card_setup()` with PIN/PUK | `TestWalletSetupAndSign` step 2 |
| 2FA challenge-response | 2FA key setup/reset | `do_challenge_response` + Qt 2FA flows (mock) |
| Card label management | Card label APIs | Client label priority + Qt label-change (mock) |

---

## Factory Reset

How a card returns to factory state (blank, `setup_done=False`) depends on the
applet version; the tests choose by themselves (`factory_reset_kind()` in
`story_helpers.py`):

| Applet | Way | What a user does |
|--------|-----|------------------|
| 0.16 and later | one command, `card_reset_factory_v3()` (`B0 FD AA 55 00`) | nothing |
| 0.12 – 0.15 | the signal protocol: one `card_reset_factory_signal()` per power cycle, five power cycles | removes and reinserts the card five times, following the status line |
| before 0.12 | none: only installing the applet again clears the card | — (below the earliest supported version) |

### The signal protocol (0.12 – 0.15)

Verified on emulated applet 0.14-0.2; source of 0.12 to 0.15-0.1 is identical.

1. The tests send `[0xB0, 0xFF, 0x00, 0x00, 0x00]`. The card answers `FF nn`,
   nn being the power cycles still to go after this one: `FF04`, `FF03`,
   `FF02`, `FF01`.
2. The card is powered off and on. The counter lives in persistent memory and
   the "signal received" flag in memory that a power cycle clears, so exactly
   one signal counts per power cycle. A second signal in the same power cycle,
   or any other command, answers `FF FF` and the count starts over.
3. The signal after the fifth cycle answers `FF 00`; the card is blank (2FA
   key, seed, keys and label wiped, PIN0 back to its initial value).

The status line says what to do and counts down. There is nothing to click:

```
Remove the card: power cycle 2 of 5, 4 to go. You have 60 s.
Reinsert the card. You have 60 s.
```

| Card | Story 0 runs | Who removes and reinserts |
|------|--------------|---------------------------|
| mock (`--use-mock-card`) | always | the mock itself |
| emulated (`SATOCHIP_SIM_CONTROL`) | always, headless too | the tests, through the power control |
| real | with `SATOCHIP_OBSERVE_GUI=1` | the user, who reads the window; without the GUI Story 0 skips, as there is nothing to read the instructions from |

With `SATOCHIP_ASSUME_FACTORY_RESET=1` Story 0 only verifies that the card is
blank, for a real card that shall not be touched.

On a real card the power cycle has to be a real one: when it was tried,
resetting the card through the reader (`SCARD_UNPOWER_CARD`) did not count
(answer `FF FF`), so the card is removed and reinserted. The emulator's
unplug and replug is a real power cycle.

Story 0 takes no extra cycle to verify: once the card answers that the reset
is done, its status is read and must show `setup_done=False`.

---

### GP-Based Reset (Dev Utility)

`scripts/remote_card_audit_reset.py` is a standalone development utility that
resets a card using GlobalPlatformPro (GP). It connects to the remote card
reader via a Podman VM and SSH tunnel, downloads `gp.jar` if needed, and
issues a GP factory reset command directly.

**Requirements:**

- Podman VM running and accessible (`podman machine ssh regtest`)
- SSH tunnel to the pcscd socket on the remote host (`192.168.13.202`)
- Card must be **unlocked** (dev card with known GP keys). Production cards
  with locked GP keys cannot be reset this way.
- `gp.jar` from GlobalPlatformPro (downloaded automatically on first run)

**Run the GP reset utility:**

```bash
python3 scripts/remote_card_audit_reset.py
```

No physical card interaction is needed. The script handles everything over the
SSH/Podman tunnel. Useful for bulk resets during development when you need to
cycle a card through many test runs without touching the reader.

⚠ **This utility is NOT part of the user story test suite.** It's a separate
development tool. The test suite always uses the APDU-based approach (Story 0)
for factory resets, which works on any card type.

---

### Choosing an Approach

| Situation | Use |
|-----------|-----|
| Running the full user story suite | Story 0 — automatic, it picks the way by applet version |
| Card is production/locked | Story 0 (the signal protocol from 0.12, the one command from 0.16) |
| No card at hand | `scripts/satochip_sim.sh up <version>`, then the tests unattended |
| Bulk dev resets of an unlocked dev card | GP-based (`remote_card_audit_reset.py`) |
| Card already blank, skip reset | `--no-reset` (a real card in `--headless` mode does this by itself) |
