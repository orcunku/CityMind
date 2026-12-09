"""Multi-city dashboard offline contract tests."""

from datetime import datetime, timedelta, timezone

from pathlib import Path

import pytest

from citymind.dashboard.multi_city import (
    city_catalog,
    OfflineDashboardDemo,
)


NOW = datetime(
    2026, 12, 6, 12, 0,
    tzinfo=timezone.utc,
)


@pytest.fixture
def demo():
    instance = OfflineDashboardDemo()
    try:
        yield instance
    finally:
        instance.close()


def test_catalog_contains_three_cities():
    rows = city_catalog()

    assert [row["city_id"] for row in rows] == [
        "izmir", "vienna", "barcelona"
    ]


def test_catalog_security():
    for row in city_catalog():
        assert row["network_authorized"] is False
        assert row["license_verified"] is False
        assert row["live_alert_allowed"] is False
        assert row["persistence_allowed"] is False


def test_initial_snapshot(demo):
    rows = demo.snapshot(now=NOW)

    assert [
        row["activation_status"] for row in rows
    ] == ["core", "inactive", "inactive"]

    assert all(row["global_used"] == 0 for row in rows)


@pytest.mark.parametrize("city", ["vienna", "barcelona"])
def test_manual_activation(demo, city):
    demo.activate(city, 120, now=NOW)

    row = next(
        row for row in demo.snapshot(now=NOW)
        if row["city_id"] == city
    )

    assert row["activation_status"] == "active"
    assert row["remaining_seconds"] == 7200
    assert row["network_authorized"] is False


def test_activation_expiry(demo):
    demo.activate("vienna", 120, now=NOW)

    rows = demo.snapshot(
        now=NOW + timedelta(minutes=120)
    )

    assert rows[1]["activation_status"] == "expired"
    assert rows[1]["remaining_seconds"] == 0


def test_manual_deactivation(demo):
    demo.activate("barcelona", 120, now=NOW)
    demo.deactivate("barcelona", now=NOW)

    rows = demo.snapshot(now=NOW)

    assert rows[2]["activation_status"] == "inactive"


def test_core_cannot_be_deactivated(demo):
    with pytest.raises(ValueError):
        demo.deactivate("izmir", now=NOW)


def test_short_activation_blocked(demo):
    with pytest.raises(ValueError):
        demo.activate("vienna", 119, now=NOW)


def test_synthetic_execution(demo):
    result = demo.run(now=NOW)

    assert result["mode"] == "synthetic_offline"
    assert result["core_available"] is True
    assert result["reserved_units"] == 1
    assert result["network_authorized"] is False
    assert result["live_alert_created"] is False


def test_quota_accounting(demo):
    demo.run(now=NOW)
    demo.run(now=NOW)

    rows = demo.snapshot(now=NOW)

    assert rows[0]["city_used"] == 2
    assert rows[0]["global_used"] == 2


def test_demo_session_isolation(demo):
    demo.activate("vienna", 120, now=NOW)
    demo.run(now=NOW)

    other = OfflineDashboardDemo()

    try:
        rows = other.snapshot(now=NOW)

        assert rows[1]["activation_status"] == "inactive"
        assert rows[0]["global_used"] == 0
    finally:
        other.close()


def test_no_automatic_activation(demo):
    demo.run(now=NOW)

    rows = demo.snapshot(now=NOW)

    assert rows[1]["activation_status"] == "inactive"
    assert rows[2]["activation_status"] == "inactive"


def test_all_three_cities_execution(demo):
    demo.activate("vienna", 120, now=NOW)
    demo.activate("barcelona", 120, now=NOW)

    result = demo.run(now=NOW)

    assert result["status"] == "success"
    assert result["core_available"] is True
    assert result["reserved_units"] == 3

    assert len(result["cities"]) == 3

    for city in result["cities"]:
        assert city["status"] == "success"
        assert city["quota_reserved"] is True
        assert city["live_alert_allowed"] is False
        assert city["exact_measurement_time_verified"] is False

    rows = demo.snapshot(now=NOW)

    assert all(row["city_used"] == 1 for row in rows)
    assert all(row["global_used"] == 3 for row in rows)


def test_optional_expiry_preserves_core(demo):
    demo.activate("vienna", 120, now=NOW)
    demo.activate("barcelona", 120, now=NOW)

    result = demo.run(
        now=NOW + timedelta(minutes=120)
    )

    assert result["core_available"] is True
    assert result["reserved_units"] == 1
    assert result["status"] == "degraded"


def test_dashboard_quota_exhaustion(demo):
    for _ in range(10):
        result = demo.run(now=NOW)
        assert result["core_available"] is True

    result = demo.run(now=NOW)

    assert result["core_available"] is False
    assert result["reserved_units"] == 0
    assert result["status"] == "failed"

    rows = demo.snapshot(now=NOW)

    assert rows[0]["city_used"] == 10
    assert rows[0]["global_used"] == 10


def test_dashboard_no_operational_permissions(demo):
    demo.activate("vienna", 120, now=NOW)
    demo.activate("barcelona", 120, now=NOW)

    result = demo.run(now=NOW)

    for key in (
        "network_authorized",
        "operational_use_authorized",
        "historical_use_authorized",
        "persistence_allowed",
        "redistribution_allowed",
        "paid_fallback_allowed",
        "live_alert_created",
    ):
        assert result[key] is False


@pytest.fixture(scope="module")
def streamlit_app_test():
    from streamlit.testing.v1 import app_test

    try:
        yield app_test.AppTest
    finally:
        # AppTest owns a shared directory for scripts created by from_string.
        app_test.TMP_DIR.cleanup()


def test_streamlit_catalog_render(streamlit_app_test):
    app = streamlit_app_test.from_string(
        "from citymind.dashboard.views.multi_city "
        "import render\nrender()"
    ).run(timeout=30)

    assert not app.exception
    assert app.title[0].value == "Multi-City Control Center"

    titles = [item.value for item in app.subheader]

    assert "Izmir" in titles
    assert "Vienna" in titles
    assert "Barcelona" in titles


def test_streamlit_demo_disabled(monkeypatch, streamlit_app_test):
    monkeypatch.delenv(
        "CITYMIND_OFFLINE_DEMO",
        raising=False,
    )

    app = streamlit_app_test.from_file(
        str(
            Path(__file__).resolve().parents[2]
            / "src/citymind/dashboard/demo_app.py"
        )
    ).run(timeout=30)

    assert not app.exception
    assert app.error[0].value == (
        "Offline demonstration is disabled."
    )

    assert len(app.button) == 0


def test_streamlit_admin_interaction(streamlit_app_test):
    app = streamlit_app_test.from_string(
        "from citymind.dashboard.views.multi_city "
        "import render_demo\nrender_demo()"
    ).run(timeout=30)

    try:
        assert not app.exception

        app.selectbox[0].set_value("vienna")
        app.button[0].click().run(timeout=30)

        assert not app.exception

        app.selectbox[0].set_value("barcelona")
        app.button[0].click().run(timeout=30)

        assert not app.exception

        app.button[2].click().run(timeout=30)

        assert not app.exception

        result = app.session_state[
            "citymind_demo_result"
        ]

        assert result["reserved_units"] == 3
        assert result["status"] == "success"
        assert result["network_authorized"] is False

    finally:
        app.session_state[
            "citymind_isolated_demo"
        ].close()
