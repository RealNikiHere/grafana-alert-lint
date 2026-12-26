"""Живые проверки GAL014/GAL015 и доступ к API Grafana (мок-сервер)."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from grafana_alert_lint.cli import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, main
from grafana_alert_lint.linter import lint_document
from grafana_alert_lint.live import (
    LiveError,
    LiveState,
    datasource_refs,
    fetch_live,
    format_hours,
    mute_coverage_minutes,
    route_matches,
    rule_mute_timings,
)


class FakeGrafana:
    """Локальный HTTP-сервер с тремя эндпоинтами Grafana."""

    def __init__(self, *, datasources, timings, policies, status=200):
        self.requests: list[tuple[str, str | None]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                outer.requests.append((self.path, self.headers.get("Authorization")))
                if status != 200:
                    self.send_response(status)
                    self.end_headers()
                    return
                if self.path == "/api/datasources":
                    payload = datasources
                elif self.path == "/api/v1/provisioning/mute-timings":
                    payload = timings
                elif self.path == "/api/v1/provisioning/policies":
                    payload = policies
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def rule(**overrides):
    base = {
        "uid": "r1",
        "title": "Правило",
        "condition": "A",
        "for": "5m",
        "noDataState": "OK",
        "execErrState": "Error",
        "labels": {"severity": "critical"},
        "annotations": {"summary": "что-то не так"},
        "data": [{"refId": "A", "model": {"expr": "up", "refId": "A"}}],
    }
    base.update(overrides)
    return base


def doc(*rules):
    return {"groups": [{"name": "g", "interval": "1m", "rules": list(rules)}]}


def state(*, datasources=("prometheus",), timings=None, routes=None):
    live = LiveState()
    live.datasource_uids = set(datasources)
    live.mute_timings = timings or {}
    live.routes = routes or []
    return live


# --- доступ к API ----------------------------------------------------------


def test_fetch_live_reads_all_three_endpoints_and_sends_token():
    policies = {
        "receiver": "telegram",
        "routes": [{"receiver": "telegram", "matchers": ['severity="critical"']}],
    }
    with FakeGrafana(
        datasources=[{"uid": "prometheus", "name": "Prometheus"}],
        timings=[{"name": "night", "time_intervals": [{"weekdays": ["monday"]}]}],
        policies=policies,
    ) as fake:
        live = fetch_live(fake.url, token="secret-token")
        assert live.datasource_uids == {"prometheus"}
        assert list(live.mute_timings) == ["night"]
        assert len(live.routes) == 2  # корневой маршрут + дочерний
        assert all(auth == "Bearer secret-token" for _, auth in fake.requests)
        assert len(fake.requests) == 3


def test_fetch_live_sends_basic_auth_when_no_token():
    import base64

    expected = "Basic " + base64.b64encode(b"admin:pw").decode()
    with FakeGrafana(datasources=[], timings=[], policies={}) as fake:
        fetch_live(fake.url, user="admin", password="pw")
        assert all(auth == expected for _, auth in fake.requests)


def test_fetch_live_http_error_is_live_error():
    with (
        FakeGrafana(datasources=[], timings=[], policies={}, status=500) as fake,
        pytest.raises(LiveError, match="HTTP 500"),
    ):
        fetch_live(fake.url)


def test_fetch_live_unreachable_is_live_error():
    with pytest.raises(LiveError):
        fetch_live("http://127.0.0.1:1", token="x", timeout=0.5)


def test_cli_unreachable_grafana_is_usage_error_with_static_findings(tmp_path, capsys):
    path = tmp_path / "rules.yml"
    path.write_text(
        "groups:\n  - name: g\n    interval: 1m\n    rules:\n"
        "      - uid: r1\n        title: t\n        condition: A\n        for: 5m\n"
        "        noDataState: OK\n        execErrState: Error\n"
        "        labels: {severity: critical}\n        annotations: {summary: 'a < b'}\n"
        "        data: [{refId: A, datasourceUid: prometheus, model: {expr: up}}]\n",
        encoding="utf-8",
    )
    code = main([str(path), "--grafana-url", "http://127.0.0.1:1", "--grafana-token", "x"])
    assert code == EXIT_USAGE
    captured = capsys.readouterr()
    assert "GAL005" in captured.out
    assert "Grafana недоступна" in captured.err


# --- matcher и покрытие mute timing ---------------------------------------


def test_route_matches_string_and_object_matchers():
    route = {"matchers": ['severity=~"critical|warning"']}
    assert route_matches(route, {"severity": "critical"})
    assert not route_matches(route, {"severity": "info"})
    # матчер anchored целиком, как в Alertmanager
    assert not route_matches({"matchers": ['severity=~"crit"']}, {"severity": "critical"})
    obj = {"object_matchers": [["component", "=", "disk"], ["severity", "!=", "info"]]}
    assert route_matches(obj, {"component": "disk", "severity": "critical"})
    assert not route_matches(obj, {"component": "node", "severity": "critical"})
    assert not route_matches({"matchers": ["битый матчер"]}, {"severity": "critical"})


def test_rule_mute_timings_collects_matching_routes_only():
    live = state(
        routes=[
            {
                "matchers": ['severity="warning"'],
                "object_matchers": [],
                "mute_time_intervals": ["night"],
                "continue": False,
            },
            {
                "matchers": ['severity="critical"'],
                "object_matchers": [],
                "mute_time_intervals": ["night", "maint"],
                "continue": False,
            },
            {
                "matchers": [],
                "object_matchers": [],
                "mute_time_intervals": ["root-mute"],
                "continue": False,
            },
        ]
    )
    assert rule_mute_timings({"severity": "critical"}, live) == ["night", "maint", "root-mute"]
    assert rule_mute_timings({"severity": "info"}, live) == ["root-mute"]


def test_mute_coverage_minutes():
    assert mute_coverage_minutes([]) == 0
    assert mute_coverage_minutes([{}]) == 7 * 24 * 60
    assert (
        mute_coverage_minutes(
            [{"weekdays": ["monday"], "times": [{"start_time": "23:00", "end_time": "24:00"}]}]
        )
        == 60
    )
    # короткие имена дней и несколько дней с одним интервалом
    assert (
        mute_coverage_minutes(
            [{"weekdays": ["mon", "tue"], "times": [{"start_time": "00:00", "end_time": "01:00"}]}]
        )
        == 120
    )
    # двойное перекрытие не считается дважды
    assert (
        mute_coverage_minutes(
            [
                {"weekdays": ["monday"], "times": [{"start_time": "10:00", "end_time": "12:00"}]},
                {"weekdays": ["monday"], "times": [{"start_time": "11:00", "end_time": "13:00"}]},
            ]
        )
        == 180
    )
    # мусор в интервале не роняет, а даёт ноль
    assert mute_coverage_minutes([{"times": [{"start_time": "xx", "end_time": "24:00"}]}]) == 0


def test_format_hours():
    assert format_hours(60) == "1 ч"
    assert format_hours(90) == "1.5 ч"
    assert format_hours(0) == "0 ч"


def test_datasource_refs_skips_builtin_and_collects_model_uid():
    r = rule(
        data=[
            {"refId": "A", "datasourceUid": "prometheus", "model": {"expr": "up"}},
            {"refId": "B", "datasourceUid": "__expr__", "model": {"type": "threshold"}},
            {
                "refId": "C",
                "dataSourceUid": "ignored",
                "model": {"datasource": {"uid": "loki"}},
            },
            {"refId": "D", "model": {"datasource": "tempo"}},
            {"refId": "E", "datasourceUid": "-- Grafana --", "model": {}},
        ]
    )
    assert datasource_refs(r) == ["prometheus", "loki", "tempo"]


# --- сами проверки ---------------------------------------------------------


def test_gal014_unknown_datasource_is_error():
    live = state(datasources=("prometheus",))
    findings = lint_document(
        doc(rule(data=[{"refId": "A", "datasourceUid": "missing", "model": {"expr": "up"}}])),
        "rules.yml",
        live=live,
    )
    gal014 = [f for f in findings if f.code == "GAL014"]
    assert len(gal014) == 1
    assert gal014[0].level == "error"
    assert "missing" in gal014[0].message and "prometheus" in gal014[0].message


def test_gal014_known_datasource_and_builtin_pass():
    live = state(datasources=("prometheus",))
    findings = lint_document(
        doc(
            rule(
                data=[
                    {"refId": "A", "datasourceUid": "prometheus", "model": {"expr": "up"}},
                    {"refId": "B", "datasourceUid": "__expr__", "model": {"type": "threshold"}},
                ]
            )
        ),
        "rules.yml",
        live=live,
    )
    assert not [f for f in findings if f.code == "GAL014"]


def test_live_checks_skipped_without_live_state():
    findings = lint_document(
        doc(rule(data=[{"refId": "A", "datasourceUid": "missing", "model": {"expr": "up"}}])),
        "rules.yml",
    )
    assert not [f for f in findings if f.code in ("GAL014", "GAL015")]


def test_gal015_partial_mute_is_warning():
    live = state(
        timings={
            "night": [
                {
                    "weekdays": ["monday"],
                    "times": [{"start_time": "23:00", "end_time": "24:00"}],
                }
            ]
        },
        routes=[
            {
                "matchers": ['severity="critical"'],
                "object_matchers": [],
                "mute_time_intervals": ["night"],
                "continue": False,
            }
        ],
    )
    findings = lint_document(doc(rule()), "rules.yml", live=live)
    gal015 = [f for f in findings if f.code == "GAL015"]
    assert len(gal015) == 1
    assert gal015[0].level == "warning"
    assert "night" in gal015[0].message and "1 ч" in gal015[0].message


def test_gal015_full_day_mute_is_error():
    live = state(
        timings={"all-day": [{}]},
        routes=[
            {
                "matchers": [],
                "object_matchers": [],
                "mute_time_intervals": ["all-day"],
                "continue": False,
            }
        ],
    )
    findings = lint_document(doc(rule()), "rules.yml", live=live)
    gal015 = [f for f in findings if f.code == "GAL015"]
    assert len(gal015) == 1
    assert gal015[0].level == "error"


def test_gal015_missing_mute_timing_in_grafana_is_warning():
    live = state(
        timings={},
        routes=[
            {
                "matchers": [],
                "object_matchers": [],
                "mute_time_intervals": ["ghost"],
                "continue": False,
            }
        ],
    )
    findings = lint_document(doc(rule()), "rules.yml", live=live)
    gal015 = [f for f in findings if f.code == "GAL015"]
    assert len(gal015) == 1
    assert gal015[0].level == "warning"
    assert "ghost" in gal015[0].message


def test_gal015_matches_rule_by_alertname_or_uid():
    live = state(
        timings={"m": [{}]},
        routes=[
            {
                "matchers": ['alertname="Правило"'],
                "object_matchers": [],
                "mute_time_intervals": ["m"],
                "continue": False,
            }
        ],
    )
    findings = lint_document(doc(rule()), "rules.yml", live=live)
    assert any(f.code == "GAL015" and f.level == "error" for f in findings)


def test_cli_live_findings_and_exit_code(tmp_path, capsys):
    path = tmp_path / "rules.yml"
    path.write_text(
        "groups:\n  - name: g\n    interval: 1m\n    rules:\n"
        "      - uid: r1\n        title: t\n        condition: A\n        for: 5m\n"
        "        noDataState: OK\n        execErrState: Error\n"
        "        labels: {severity: critical}\n        annotations: {summary: 's'}\n"
        "        data: [{refId: A, datasourceUid: missing, model: {expr: up}}]\n",
        encoding="utf-8",
    )
    with FakeGrafana(
        datasources=[{"uid": "prometheus"}],
        timings=[],
        policies={"receiver": "telegram", "routes": []},
    ) as fake:
        code = main([str(path), "--grafana-url", fake.url, "--grafana-token", "t"])
        assert code == EXIT_FINDINGS
        out = capsys.readouterr().out
        assert "error GAL014" in out


def test_cli_live_clean_returns_ok(tmp_path, capsys):
    path = tmp_path / "rules.yml"
    path.write_text(
        "groups:\n  - name: g\n    interval: 1m\n    rules:\n"
        "      - uid: r1\n        title: t\n        condition: A\n        for: 5m\n"
        "        noDataState: OK\n        execErrState: Error\n"
        "        labels: {severity: critical}\n        annotations: {summary: 's'}\n"
        "        data: [{refId: A, datasourceUid: prometheus, model: {expr: up}}]\n",
        encoding="utf-8",
    )
    with FakeGrafana(
        datasources=[{"uid": "prometheus"}],
        timings=[],
        policies={"receiver": "telegram", "routes": []},
    ) as fake:
        code = main([str(path), "--grafana-url", fake.url, "--grafana-token", "t"])
        assert code == EXIT_OK
        assert "ошибок: 0" in capsys.readouterr().out
