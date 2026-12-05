"""Self-contained HTML report (``scan --html-out``) for people who do not use a terminal.

The page is rendered from the same dictionary as ``--json``, so the two always agree.
It is one file with inline CSS: no JavaScript, fonts or images from the internet, so
it opens offline, in an email attachment or printed to PDF. Every value from the
scanned machine or an advisory feed is HTML-escaped, and only ``http(s)`` links are
rendered.
"""

from __future__ import annotations

from collections import Counter
from html import escape
from pathlib import Path
from typing import Any

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
_STATUS_ORDER = {"FAIL": 0, "WAIVED": 1, "PASS": 2, "SKIP": 3}
_SEVERITY_ORDER = {s: i for i, s in enumerate(SEVERITIES)}

CSS = """
:root{--bg:#f6f7f9;--card:#fff;--text:#1b2330;--muted:#5d6878;--line:#dfe3e9;
--red:#c62828;--red-bg:#fdecec;--amber:#a15c00;--amber-bg:#fff3dc;--green:#1d7a3c;
--green-bg:#e6f4ea;--blue:#1d5fa8;--blue-bg:#e5effa;--grey:#5d6878;--grey-bg:#eef0f3}
@media (prefers-color-scheme:dark){:root{--bg:#0f141b;--card:#171e28;--text:#e6ebf2;
--muted:#9aa6b6;--line:#2a3442;--red:#ff8a80;--red-bg:#3a1d1f;--amber:#ffcc80;
--amber-bg:#3a2c14;--green:#81c995;--green-bg:#17301f;--blue:#8ab4f8;--blue-bg:#182a42;
--grey:#9aa6b6;--grey-bg:#232c38}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 -apple-system,
"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:1180px;margin:0 auto;padding:28px 22px 40px}
header{margin-bottom:18px}
h1{font-size:26px;margin:0 0 4px}
h2{font-size:19px;margin:30px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--line)}
.meta{color:var(--muted);margin:0}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin:18px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card .label{color:var(--muted);font-size:13px;text-transform:uppercase;letter-spacing:.04em}
.card .value{font-size:28px;font-weight:700;margin:4px 0 2px}
.card .sub{color:var(--muted);font-size:13px}
.box{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:4px 0;
overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;vertical-align:top;padding:8px 12px;border-bottom:1px solid var(--line)}
td.wrap{overflow-wrap:anywhere;min-width:14em}
th{color:var(--muted);font-weight:600;font-size:13px;white-space:nowrap}
tr:last-child td{border-bottom:none}
code,.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:13px}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:700;
white-space:nowrap}
.FAIL,.CRITICAL{background:var(--red-bg);color:var(--red)}
.HIGH{background:var(--red-bg);color:var(--red)}
.MEDIUM,.WAIVED-exp{background:var(--amber-bg);color:var(--amber)}
.PASS,.ok{background:var(--green-bg);color:var(--green)}
.WAIVED,.LOW{background:var(--blue-bg);color:var(--blue)}
.SKIP,.UNKNOWN{background:var(--grey-bg);color:var(--grey)}
.exploited{background:var(--red);color:#fff}
.good{color:var(--green)}.bad{color:var(--red)}.warn{color:var(--amber)}
ol.fix{background:var(--card);border:1px solid var(--line);border-radius:10px;margin:0;
padding:12px 16px 12px 40px}
ol.fix li{margin:6px 0}
details{margin:10px 0}
summary{cursor:pointer;color:var(--blue);font-weight:600}
.muted{color:var(--muted)}
ul.notes{margin:0;padding-left:20px;color:var(--muted)}
footer{margin-top:34px;color:var(--muted);font-size:13px;border-top:1px solid var(--line);
padding-top:12px}
@media print{body{background:#fff}details{display:block}details>*{display:block}
summary{display:none}.box,.card,ol.fix{break-inside:avoid}}
"""


def _e(value: Any) -> str:
    return escape("" if value is None else str(value), quote=True)


def _link(url: Any, text: Any) -> str:
    url = str(url or "")
    if url.startswith(("https://", "http://")):
        return f'<a href="{_e(url)}" rel="noopener noreferrer">{_e(text)}</a>'
    return _e(text)


def _badge(label: Any, css: str | None = None) -> str:
    label = str(label)
    return f'<span class="badge {_e(css or label)}">{_e(label)}</span>'


def _advisory_url(vuln: dict[str, Any]) -> str:
    return str(vuln.get("url") or f"https://osv.dev/vulnerability/{vuln.get('id', '')}")


def _card(label: str, value: str, sub: str = "", css: str = "") -> str:
    value_class = f"value {css}".strip()
    return (
        f'<div class="card"><div class="label">{_e(label)}</div>'
        f'<div class="{value_class}">{value}</div><div class="sub">{sub}</div></div>'
    )


def _cards(report: dict[str, Any]) -> str:
    hardening = report.get("hardening") or {}
    score = hardening.get("score")
    counts = (
        f"{hardening.get('passed', 0)} pass · {hardening.get('failed', 0)} fail · "
        f"{hardening.get('waived', 0)} waived · {hardening.get('skipped', 0)} skipped"
    )
    score_css = (
        "" if score is None else ("good" if score >= 80 else "warn" if score >= 60 else "bad")
    )
    cards = [
        _card("Hardening score", "n/a" if score is None else f"{score:.1f}%", counts, score_css)
    ]

    failed = Counter(c["severity"] for c in hardening.get("checks", []) if c["status"] == "FAIL")
    by_severity = " · ".join(f"{s} {failed[s]}" for s in SEVERITIES if failed.get(s)) or "none"
    total = sum(failed.values())
    cards.append(_card("Failed controls", str(total), _e(by_severity), "bad" if total else "good"))

    cve = report.get("cve")
    if cve:
        sev = cve.get("severity_counts") or {}
        sev_text = " · ".join(f"{s[0]} {sev.get(s, 0)}" for s in SEVERITIES[:4])
        patch = cve.get("os_patch")
        if patch:
            missing = len(patch.get("missing_updates") or [])
            if not patch.get("determined", True):  # reports older than 0.6.0 lack the key
                state, css = "not determined", "warn"
            elif patch.get("up_to_date"):
                state, css = "up to date", "good"
            else:
                state, css = f"{missing} update(s) missing", "bad"
            if patch.get("supported") is False:
                state += " · no longer supported"
                css = "bad"
            cards.append(
                _card(
                    "OS patch level",
                    _e(state),
                    _e(f"{patch.get('installed')} → latest {patch.get('latest')}"),
                    css,
                )
            )
            cards.append(_card("Open OS CVEs", str(cve.get("unique_cves", 0)), _e(sev_text)))
        else:
            cards.append(
                _card(
                    "Vulnerable packages",
                    str(cve.get("vulnerable_packages", 0)),
                    _e(f"{cve.get('unique_cves', 0)} unique CVEs · {sev_text}"),
                    "bad" if cve.get("vulnerable_packages") else "good",
                )
            )
        exploited = cve.get("exploited_cves") or []
        cards.append(
            _card(
                "Exploited in the wild",
                str(len(exploited)),
                _e(", ".join(exploited[:3]) or "none known"),
                "bad" if exploited else "good",
            )
        )
    correlation = report.get("correlation") or {}
    top = correlation.get("max_effective_score")
    critical = (correlation.get("counts") or {}).get("CRITICAL", 0)
    cards.append(
        _card(
            "Highest risk (R_eff)",
            "–" if top is None else f"{top:.1f}",
            _e(f"{critical} CRITICAL finding(s)"),
            "bad" if critical else "",
        )
    )
    policy = report.get("policy")
    if policy:
        expired = len(policy.get("expired_waivers") or [])
        waived = len(policy.get("waived_controls") or []) + len(
            policy.get("waived_advisories") or []
        )
        cards.append(
            _card(
                "Policy",
                str(waived),
                _e(f"waived findings · {expired} expired waiver(s)"),
                "warn" if expired else "",
            )
        )
    return f'<section class="cards">{"".join(cards)}</section>'


def _fix_first(report: dict[str, Any]) -> str:
    items: list[str] = []
    for risk in (report.get("correlation") or {}).get("risks", []):
        if risk["effective_risk"] != "CRITICAL" or len(items) >= 10:
            continue
        cves = risk.get("cves") or []
        shown = ", ".join(cves[:3]) + (f" +{len(cves) - 3}" if len(cves) > 3 else "")
        items.append(
            f"<li>{_badge('CRITICAL')} <strong>{_e(risk['package'])}</strong> "
            f"<span class='muted'>(R_eff {risk['effective_score']:.1f}; {_e(shown)})</span></li>"
        )
    checks = (report.get("hardening") or {}).get("checks", [])
    for check in sorted(
        (c for c in checks if c["status"] == "FAIL" and c["severity"] in ("CRITICAL", "HIGH")),
        key=lambda c: (_SEVERITY_ORDER.get(c["severity"], 9), c["control_id"]),
    ):
        remediation = check.get("remediation") or ""
        items.append(
            f"<li>{_badge(check['severity'])} <strong>{_e(check['title'])}</strong> "
            f"<code>{_e(check['control_id'])}</code>"
            + (f"<br><span class='muted'>{_e(remediation)}</span>" if remediation else "")
            + "</li>"
        )
    patch = (report.get("cve") or {}).get("os_patch")
    if patch and patch.get("missing_updates"):
        items.insert(
            0,
            f"<li>{_badge('CRITICAL' if (report['cve'].get('exploited_cves')) else 'HIGH')} "
            f"<strong>Install the missing {_e(patch.get('vendor'))} security updates</strong>: "
            f"{_e(', '.join(patch['missing_updates'][:3]))}</li>",
        )
    if not items:
        return "<p class='good'>Nothing critical or high to fix.</p>"
    return f"<ol class='fix'>{''.join(items)}</ol>"


def _os_patch(cve: dict[str, Any] | None) -> str:
    patch = (cve or {}).get("os_patch")
    if not patch:
        return ""
    rows = [
        ("Product", patch.get("product")),
        ("Installed", patch.get("installed")),
        (
            "Latest",
            f"{patch.get('latest')} ({patch.get('latest_update')}, {patch.get('latest_release')})",
        ),
        ("Missing updates", ", ".join(patch.get("missing_updates") or []) or "none"),
        ("Still supported", {True: "yes", False: "no", None: "unknown"}[patch.get("supported")]),
    ]
    body = "".join(f"<tr><th>{_e(k)}</th><td>{_e(v)}</td></tr>" for k, v in rows)
    return f"<h2>Operating system updates</h2><div class='box'><table>{body}</table></div>"


def _controls_table(checks: list[dict[str, Any]], *, remediation: bool) -> str:
    head = "<tr><th>Status</th><th>Control</th><th>Severity</th><th>Expected</th><th>Actual</th>"
    head += "<th>Evidence</th>" + ("<th>Fix</th>" if remediation else "") + "</tr>"
    rows = []
    for c in checks:
        rows.append(
            f"<tr><td>{_badge(c['status'])}</td><td><strong>{_e(c['title'])}</strong><br>"
            f"<code>{_e(c['control_id'])}</code></td><td>{_badge(c['severity'])}</td>"
            f"<td>{_e(c['expected'])}</td>"
            f"<td>{_e(c['actual'] if c['actual'] is not None else '-')}</td>"
            f"<td class='muted wrap'>{_e(c.get('evidence'))}</td>"
            + (f"<td class='wrap'>{_e(c.get('remediation'))}</td>" if remediation else "")
            + "</tr>"
        )
    return f"<div class='box'><table>{head}{''.join(rows)}</table></div>"


def _controls(report: dict[str, Any]) -> str:
    checks = sorted(
        (report.get("hardening") or {}).get("checks", []),
        key=lambda c: (
            _STATUS_ORDER.get(c["status"], 9),
            _SEVERITY_ORDER.get(c["severity"], 9),
            c["control_id"],
        ),
    )
    open_items = [c for c in checks if c["status"] in ("FAIL", "WAIVED")]
    others = [c for c in checks if c["status"] not in ("FAIL", "WAIVED")]
    out = ["<h2>Hardening controls</h2>"]
    out.append(
        _controls_table(open_items, remediation=True)
        if open_items
        else "<p class='good'>Every evaluated control passes.</p>"
    )
    if others:
        out.append(
            f"<details><summary>Passed and skipped controls ({len(others)})</summary>"
            f"{_controls_table(others, remediation=False)}</details>"
        )
    return "".join(out)


def _risks(report: dict[str, Any]) -> str:
    cve = report.get("cve")
    risks = (report.get("correlation") or {}).get("risks", [])
    if not cve:
        return ""
    label = {"msrc": "Component", "apple": "Fixed by update"}.get(cve.get("source"), "Package")
    if not risks:
        return "<h2>Vulnerabilities and risk</h2><p class='good'>No open vulnerabilities found.</p>"
    findings = {(f["package"], f["version"]): f for f in cve.get("findings", [])}
    rows = []
    for risk in risks:
        finding = findings.get((risk["package"], risk["version"]), {})
        vulns = finding.get("vulnerabilities", [])
        items = []
        for v in vulns:
            badges = _badge(v.get("severity", "UNKNOWN"))
            if v.get("exploited"):
                badges += " " + _badge("exploited", "exploited")
            cvss = f" · CVSS {v['cvss_score']}" if v.get("cvss_score") is not None else ""
            fixed = f" · fixed in {_e(v['fixed_in'])}" if v.get("fixed_in") else ""
            items.append(
                f"<tr><td>{_link(_advisory_url(v), v.get('id'))}</td><td>{badges}</td>"
                f"<td>{_e(v.get('summary'))}<span class='muted'>{_e(cvss)}{fixed}</span></td></tr>"
            )
        detail = (
            f"<details><summary>{len(vulns)} advisories</summary>"
            f"<table>{''.join(items)}</table></details>"
            if items
            else ""
        )
        rows.append(
            f"<tr><td>{_badge(risk['effective_risk'])}</td>"
            f"<td class='mono'>{risk['effective_score']:.1f}</td>"
            f"<td><strong>{_e(risk['package'])}</strong>{detail}</td><td>{_e(risk['exposure'])}</td>"
            f"<td class='muted'>{_e(risk['context_note'])}</td></tr>"
        )
    head = f"<tr><th>Risk</th><th>R_eff</th><th>{_e(label)}</th><th>Exposure</th><th>Why</th></tr>"
    return (
        "<h2>Vulnerabilities and risk</h2>"
        f"<p class='muted'>R_eff = min(10, S_base × W_net × W_sand × W_kern); exploited CVEs "
        f"are always CRITICAL. {len(risks)} finding(s), highest first.</p>"
        f"<div class='box'><table>{head}{''.join(rows)}</table></div>"
    )


def _waivers(report: dict[str, Any]) -> str:
    policy = report.get("policy")
    if not policy:
        return ""
    rows = []
    for kind, items in (
        ("control", policy.get("waived_controls") or []),
        ("advisory", policy.get("waived_advisories") or []),
        ("expired", policy.get("expired_waivers") or []),
    ):
        for item in items:
            state = _badge("expired", "FAIL") if kind == "expired" else _badge("WAIVED")
            rows.append(
                f"<tr><td>{state}</td><td><code>{_e(item['id'])}</code>"
                + (f" in <code>{_e(item['advisory'])}</code>" if item.get("advisory") else "")
                + "</td>"
                f"<td>{_e(item.get('reason'))}</td><td class='mono'>{_e(item.get('expires'))}</td>"
                f"<td>{_e(item.get('owner') or '-')}</td></tr>"
            )
    disabled = policy.get("disabled_controls") or []
    out = [
        "<h2>Policy</h2>",
        f"<p class='muted'>{_e(policy.get('path'))} · sha256 "
        f"<code>{_e(str(policy.get('sha256'))[:16])}</code>…"
        + (f" · switched off: {_e(', '.join(disabled))}" if disabled else "")
        + "</p>",
    ]
    if rows:
        out.append(
            "<div class='box'><table><tr><th>State</th><th>Id</th><th>Reason</th>"
            f"<th>Expires</th><th>Owner</th></tr>{''.join(rows)}</table></div>"
        )
    return "".join(out)


def _sockets(report: dict[str, Any]) -> str:
    sockets = (report.get("hardening") or {}).get("sockets", [])
    if not sockets:
        return ""
    rows = "".join(
        f"<tr><td>{_e(s['protocol'])}</td><td class='mono'>{_e(s['address'])}</td>"
        f"<td class='mono'>{_e(s['port'])}</td><td>{_e(s.get('process') or '?')}</td>"
        f"<td>{_badge('public', 'FAIL') if s.get('exposed') else _badge('loopback', 'PASS')}"
        "</td></tr>"
        for s in sockets
    )
    return (
        f"<details><summary>Listening sockets ({len(sockets)})</summary><div class='box'><table>"
        "<tr><th>Proto</th><th>Address</th><th>Port</th><th>Process</th><th>Exposure</th></tr>"
        f"{rows}</table></div></details>"
    )


def render_html(report: dict[str, Any]) -> str:
    """The HTML report for one ``--json`` report dictionary (deterministic)."""
    host = report.get("host") or {}
    hostname = host.get("hostname") or "this computer"
    notes = [
        *((report.get("hardening") or {}).get("notes") or []),
        *((report.get("cve") or {}).get("errors") or []),
        *((report.get("cve") or {}).get("notes") or []),
        *(report.get("notes") or []),
    ]
    notes_html = (
        "<h2>Notes</h2><ul class='notes'>" + "".join(f"<li>{_e(n)}</li>" for n in notes) + "</ul>"
        if notes
        else ""
    )
    title = f"Security audit report: {hostname}"
    return (
        "<!doctype html>\n<html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<meta name='color-scheme' content='light dark'>"
        f"<title>{_e(title)}</title><style>{CSS}</style></head><body><main>"
        f"<header><h1>{_e(title)}</h1><p class='meta'>{_e(host.get('os') or '')} · "
        f"generated {_e(report.get('generated_at') or '')} · deb-sec-audit "
        f"{_e(report.get('version') or '')}</p></header>"
        f"{_cards(report)}<h2>What to fix first</h2>{_fix_first(report)}"
        f"{_os_patch(report.get('cve'))}{_controls(report)}{_risks(report)}"
        f"{_waivers(report)}<h2>Details</h2>{_sockets(report)}{notes_html}"
        "<footer>Generated by deb-sec-audit: deterministic, rule-based checks with no AI. "
        "Vulnerability data from OSV, the Microsoft Security Update Guide, SOFA, CVE records "
        "and the CISA Known Exploited Vulnerabilities catalog. Scans never change the "
        "computer; fixes are in the dry-run remediation script.</footer>"
        "</main></body></html>\n"
    )


def write_html(text: str, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path
