"""Живые проверки против работающей Grafana.

Статические проверки (`linter.py`) читают провижининг и не знают, что реально
загружено в Grafana. Этот модуль спрашивает у самого сервера:

- какие datasource существуют (`GET /api/datasources`);
- какие mute timing и политики уведомлений загружены
  (`GET /api/v1/provisioning/mute-timings`, `/api/v1/provisioning/policies`).

Только стандартная библиотека: `urllib.request` и `json`, без зависимостей.

Доступ: токен (`GRAFANA_TOKEN` или `--grafana-token`) либо HTTP Basic
(`GRAFANA_USER`/`GRAFANA_PASSWORD`). Пароль не надо передавать в командной
строке: его видно в `ps`.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

# Встроенные uid, которых нет в списке /api/datasources.
BUILTIN_DATASOURCE_UIDS = {"__expr__", "-- Grafana --", "-- Mixed --", "grafana"}

WEEKDAYS = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"]
WEEK_MINUTES = 7 * 24 * 60

MATCHER_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(=~|!~|!=|=)\s*(.*?)\s*$")


class LiveError(Exception):
    """Не удалось получить данные от Grafana (сеть, авторизация, ответ)."""


@dataclass
class LiveState:
    """Что загружено в живую Grafana."""

    datasource_uids: set[str] = field(default_factory=set)
    # имя mute timing -> список time_intervals (как их отдаёт API)
    mute_timings: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    # плоский список маршрутов политик: matchers, mute_time_intervals, continue
    routes: list[dict[str, Any]] = field(default_factory=list)


def _request_json(url: str, *, token: str | None, user: str | None, password: str | None,
                  timeout: float) -> Any:
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    elif user:
        import base64

        raw = f"{user}:{password or ''}".encode()
        request.add_header("Authorization", "Basic " + base64.b64encode(raw).decode())
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise LiveError(f"{url}: HTTP {exc.code} {exc.reason}") from exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise LiveError(f"{url}: {exc}") from exc
    except (ValueError, UnicodeDecodeError) as exc:
        raise LiveError(f"{url}: ответ не JSON: {exc}") from exc


def _flatten_routes(node: Any) -> list[dict[str, Any]]:
    """Дерево политик (root и routes[]) → плоский список маршрутов."""
    out: list[dict[str, Any]] = []
    if not isinstance(node, dict):
        return out
    for route in [node] + (node.get("routes") or []):
        if not isinstance(route, dict):
            continue
        entry = {
            "matchers": route.get("matchers") or [],
            "object_matchers": route.get("object_matchers") or [],
            "mute_time_intervals": list(route.get("mute_time_intervals") or []),
            "continue": bool(route.get("continue", False)),
        }
        out.append(entry)
        # вложенные routes бывают и у дочерних маршрутов
        if route is not node:
            for child in route.get("routes") or []:
                if isinstance(child, dict):
                    out.append(
                        {
                            "matchers": child.get("matchers") or [],
                            "object_matchers": child.get("object_matchers") or [],
                            "mute_time_intervals": list(child.get("mute_time_intervals") or []),
                            "continue": bool(child.get("continue", False)),
                        }
                    )
    return out


def fetch_live(
    grafana_url: str,
    *,
    token: str | None = None,
    user: str | None = None,
    password: str | None = None,
    timeout: float = 15.0,
) -> LiveState:
    """Читает datasources, mute timings и policies из Grafana."""
    base = grafana_url.rstrip("/")
    common = {"token": token, "user": user, "password": password, "timeout": timeout}

    datasources = _request_json(f"{base}/api/datasources", **common)
    timings = _request_json(f"{base}/api/v1/provisioning/mute-timings", **common)
    policies = _request_json(f"{base}/api/v1/provisioning/policies", **common)

    state = LiveState()
    for item in datasources if isinstance(datasources, list) else []:
        if isinstance(item, dict) and isinstance(item.get("uid"), str) and item["uid"]:
            state.datasource_uids.add(item["uid"])

    for item in timings if isinstance(timings, list) else []:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        intervals = item.get("time_intervals")
        if isinstance(name, str) and name and isinstance(intervals, list):
            state.mute_timings[name] = [iv for iv in intervals if isinstance(iv, dict)]

    state.routes = _flatten_routes(policies)
    return state


def _parse_time(value: Any) -> int | None:
    """'HH:MM' → минуты от 00:00 (24:00 = 1440); мусор → None."""
    if not isinstance(value, str):
        return None
    parts = value.strip().split(":")
    if len(parts) != 2 or not all(part.isdigit() for part in parts):
        return None
    hours, minutes = int(parts[0]), int(parts[1])
    if minutes >= 60 or hours > 24 or (hours == 24 and minutes != 0):
        return None
    return hours * 60 + minutes


def mute_coverage_minutes(intervals: list[dict[str, Any]]) -> int:
    """Сколько минут в неделе покрывают mute-интервалы (без двойного счёта)."""
    covered: set[int] = set()
    for interval in intervals:
        if not isinstance(interval, dict):
            continue
        raw_days = interval.get("weekdays")
        if isinstance(raw_days, list) and raw_days:
            days = []
            for day in raw_days:
                # Grafana принимает и короткие имена, и полные
                name = str(day).strip().lower()
                for index, full in enumerate(WEEKDAYS):
                    if full == name or full[:3] == name:
                        days.append(index)
                        break
        else:
            days = list(range(7))

        times = interval.get("times")
        ranges: list[tuple[int, int]] = []
        if isinstance(times, list) and times:
            for span in times:
                if not isinstance(span, dict):
                    continue
                start = _parse_time(span.get("start_time"))
                end = _parse_time(span.get("end_time"))
                if start is None or end is None:
                    continue
                if end < start:
                    # переход через полночь Grafana не принимает, но на всякий
                    # случай считаем как два куска
                    ranges.append((start, 1440))
                    ranges.append((0, end))
                else:
                    ranges.append((start, end))
        else:
            ranges.append((0, 1440))

        for day in days:
            for start, end in ranges:
                for minute in range(day * 1440 + start, day * 1440 + end):
                    covered.add(minute)
    return len(covered)


def _parse_matcher_string(text: Any) -> tuple[str, str, str] | None:
    if not isinstance(text, str):
        return None
    match = MATCHER_RE.match(text)
    if not match:
        return None
    name, op, value = match.groups()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    return name, op, value


def _matcher_matches(name: str, op: str, expected: str, labels: dict[str, str]) -> bool:
    actual = labels.get(name)
    if op in ("=", "!="):
        ok = actual == expected
        return ok if op == "=" else not ok
    pattern = re.compile(rf"^(?:{expected})$")
    ok = actual is not None and pattern.match(actual) is not None
    return ok if op == "=~" else not ok


def route_matches(route: dict[str, Any], labels: dict[str, str]) -> bool:
    """Все ли матчеры маршрута подходят под метки правила."""
    raw_matchers: list[tuple[str, str, str]] = []
    for item in route.get("matchers") or []:
        parsed = _parse_matcher_string(item)
        if parsed is None:
            return False
        raw_matchers.append(parsed)
    for item in route.get("object_matchers") or []:
        if not isinstance(item, (list, tuple)) or len(item) != 3:
            return False
        raw_matchers.append((str(item[0]), str(item[1]), str(item[2])))
    return all(_matcher_matches(name, op, value, labels) for name, op, value in raw_matchers)


def rule_mute_timings(labels: dict[str, str], live: LiveState) -> list[str]:
    """Mute timings маршрутов, под которые попадает правило."""
    names: list[str] = []
    for route in live.routes:
        muting = route.get("mute_time_intervals") or []
        if not muting:
            continue
        if route_matches(route, labels):
            for name in muting:
                if isinstance(name, str) and name not in names:
                    names.append(name)
    return names


def format_hours(minutes: int) -> str:
    hours = minutes / 60
    if abs(hours - round(hours)) < 1e-9:
        return f"{round(hours)} ч"
    return f"{hours:.1f} ч"


def datasource_refs(rule: dict[str, Any]) -> list[str]:
    """Все uid datasource, на которые ссылается правило (кроме встроенных)."""
    uids: list[str] = []
    for item in rule.get("data") or []:
        if not isinstance(item, dict):
            continue
        item_uid = item.get("datasourceUid")
        candidates: list[Any] = [item_uid]
        model = item.get("model")
        if isinstance(model, dict):
            datasource = model.get("datasource")
            if isinstance(datasource, dict):
                candidates.append(datasource.get("uid"))
            elif isinstance(datasource, str):
                candidates.append(datasource)
            candidates.append(model.get("datasourceUid"))
        for candidate in candidates:
            if isinstance(candidate, str) and candidate and candidate not in uids:
                if candidate in BUILTIN_DATASOURCE_UIDS:
                    continue
                uids.append(candidate)
    return uids

