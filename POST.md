# Черновик объявления (2026-11-25)

Куда: Grafana Community → категория **Alerting** (тема "Built a linter for
provisioned alert rules after two incidents"), затем r/grafana.
Правила обеих площадок требуют "не реклама ради рекламы" — пост держим как
историю про инциденты, инструмент вторичен. Ответы в треде читать первые сутки.

---

**Title:** Linter for provisioned Grafana alert rules — after two silent failures

Alert rules are code, but nothing reviews them. The Grafana UI shows a rule as
configured, and provisioning accepts whatever YAML you feed it. I lost a day and
a half of on-call to two rules that looked fine and did not work:

1. `up{job="node"} == 0` with `noDataState: Alerting`. On a healthy host the
   expression returns *nothing* — the series is filtered out — so Grafana sees
   "no data" and turns it into an alert. The rule fired forever and could never
   resolve. The obvious test ("stop the exporter") passed: stop it — Firing,
   start it — Resolved. The monitoring was working exactly backwards.
2. `<` inside an annotation. Grafana sends Telegram notifications with
   `parse_mode=HTML`, the `<` starts a tag, Telegram answers 400, the alert fires
   and the message is dropped. Nothing in the UI shows this; the error lives in
   the Grafana log.

Both are detectable statically. So I wrote `galint` — it reads
`provisioning/alerting/*.yml` and reports what would silently misbehave: filtering
comparisons under `noDataState: Alerting`, `condition` pointing at a missing
`refId`, duplicate `uid`/`title` (uid per org, title per org+folder), unparsable
group `interval`, HTML-unsafe annotations, and a few schema checks. Style checks
(missing `severity`, missing `for`, `for` shorter than the evaluation step) are
opt-in, so a first run does not drown you in opinion.

```bash
pipx install grafana-alert-lint
galint deploy/grafana/alerting/
```

In CI:

```yaml
- run: pipx install grafana-alert-lint && galint deploy/grafana/alerting/
```

Exit codes: 0 clean, 1 findings, 2 unreadable input (so "rules are broken" never
looks like "rules are fine").

Repo: https://github.com/RealNikiHere/grafana-alert-lint
PyPI: https://pypi.org/project/grafana-alert-lint/

Feedback wanted, especially from people who provision rules through Terraform or
the HTTP API: which checks are missing that would have caught *your* incident,
and which of mine are wrong. I would rather delete a check than ship a false
positive.

---

## Чек-лист перед постом

- [ ] прогнать `galint` на примере читателя — ссылка на живой PyPI-пакет есть;
- [ ] проверить, что CI пакета зелёный (бейдж в README);
- [ ] в посте не обещать "ловит всё" — в README есть раздел "What it does NOT check";
- [ ] упомянуть, что сообщения в 0.1.0 на русском (или убрать, если выйдет 0.2.0);
- [ ] после публикации — ответить в треде, а не только вставить ссылку.
