"""Unit tests of the mock card's factory reset: the card side of Story 0.

The mock models what the applet does: the signal protocol of applet 0.12 to
0.15 (CardEdge.java) and the single command from 0.16 on (Satochip.java).
See "Power control and factory reset" in story_helpers.py.
"""

import time

import pytest

from electrum.plugins.satochip.tests.ui_workflows.mock_card import (
    STATE_BLANK,
    STATE_PIN_BLOCKED,
    STATE_SEEDED,
    CardSetupNotDoneError,
    MockCardConnector,
    MockCardConnectorFactory,
    UnsupportedFeatureError,
)


def _sw(result):
    return (result[1], result[2])


def _wait(condition, timeout: float = 5.0) -> None:
    end = time.time() + timeout
    while time.time() < end:
        if condition():
            return
        time.sleep(0.02)
    raise AssertionError("the mock card did not change presence in time")


def _power_cycle(cc) -> None:
    """Remove the card and reinsert it."""
    cc.simulate_unplug(delay=0.0)
    _wait(lambda: not cc.card_present)
    cc.simulate_replug(delay=0.0)
    _wait(lambda: cc.card_present)


class TestFactoryResetSignal:
    """Applet 0.12 to 0.15: one signal per power cycle, five power cycles."""

    def test_counts_power_cycles(self):
        cc = MockCardConnector(state=STATE_SEEDED, protocol_version=14)
        answers = [_sw(cc.card_reset_factory_signal())]
        for _ in range(4):
            _power_cycle(cc)
            answers.append(_sw(cc.card_reset_factory_signal()))
        assert answers == [(0xFF, 4), (0xFF, 3), (0xFF, 2), (0xFF, 1), (0xFF, 0)]
        assert cc.state == STATE_BLANK
        assert cc.card_get_status()[3]["setup_done"] is False

    def test_second_signal_in_the_same_power_cycle_starts_over(self):
        cc = MockCardConnector(state=STATE_SEEDED, protocol_version=14)
        assert _sw(cc.card_reset_factory_signal()) == (0xFF, 4)
        assert _sw(cc.card_reset_factory_signal()) == (0xFF, 0xFF)
        assert cc.state == STATE_SEEDED
        _power_cycle(cc)
        assert _sw(cc.card_reset_factory_signal()) == (0xFF, 4)

    def test_any_other_command_starts_over(self):
        cc = MockCardConnector(state=STATE_SEEDED, protocol_version=14)
        assert _sw(cc.card_reset_factory_signal()) == (0xFF, 4)
        cc.card_get_status()
        assert _sw(cc.card_reset_factory_signal()) == (0xFF, 0xFF)
        _power_cycle(cc)
        assert _sw(cc.card_reset_factory_signal()) == (0xFF, 4)

    def test_commands_the_card_never_sees_keep_the_count(self):
        cc = MockCardConnector(state=STATE_SEEDED, protocol_version=14)
        assert _sw(cc.card_reset_factory_signal()) == (0xFF, 4)
        _power_cycle(cc)
        cc.card_disconnect()
        assert _sw(cc.card_reset_factory_signal()) == (0xFF, 3)

    @pytest.mark.parametrize("version", [11, 16])
    def test_other_applets_do_not_know_the_signal(self, version):
        cc = MockCardConnector(state=STATE_SEEDED, protocol_version=version)
        assert _sw(cc.card_reset_factory_signal()) == (0x6D, 0x00)
        assert cc.state == STATE_SEEDED


class TestFactoryResetV3:
    """Applet from 0.16 on: one command, nothing to remove."""

    def test_one_command_resets(self):
        cc = MockCardConnector(state=STATE_PIN_BLOCKED, protocol_version=16)
        assert _sw(cc.card_reset_factory_v3()) == (0x90, 0x00)
        assert cc.state == STATE_BLANK

    def test_blank_card(self):
        cc = MockCardConnector(state=STATE_BLANK, protocol_version=16)
        with pytest.raises(CardSetupNotDoneError):
            cc.card_reset_factory_v3()

    @pytest.mark.parametrize("version", [11, 12, 14, 15])
    def test_older_applets_do_not_know_the_command(self, version):
        cc = MockCardConnector(state=STATE_SEEDED, protocol_version=version)
        with pytest.raises(UnsupportedFeatureError):
            cc.card_reset_factory_v3()
        assert cc.state == STATE_SEEDED


class TestMockProtocolVersion:
    """SATOCHIP_MOCK_PROTOCOL_VERSION makes the mock play another applet version."""

    def test_environment_selects_the_applet_version(self, monkeypatch):
        monkeypatch.setenv("SATOCHIP_MOCK_PROTOCOL_VERSION", "14")
        assert MockCardConnectorFactory.create("SEEDED").protocol_version == 14
        assert MockCardConnectorFactory.create("SEEDED", protocol_version=12).protocol_version == 12

    def test_default_is_the_current_applet(self, monkeypatch):
        monkeypatch.delenv("SATOCHIP_MOCK_PROTOCOL_VERSION", raising=False)
        assert MockCardConnectorFactory.create("SEEDED").protocol_version == 16
