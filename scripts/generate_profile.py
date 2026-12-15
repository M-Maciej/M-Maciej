#!/usr/bin/env python3
"""Generate animated Hyprland-styled dark SVG profile cards for github.com/M-Maciej.

Pulls strictly AGGREGATE public telemetry from https://gitea.shadowrend.com/
(live activity overview HTML + /activity/-/heatmap JSON) and optional aggregate
repository size & primary language counts via Vault secret/gitea/agent.

PRIVACY & POLICY GUARANTEE (FAIL-CLOSED):
- Never stores, logs, or emits private repository names, commit messages,
  proprietary source code, secrets, or forbidden claims.
- Every generated SVG, JSON snapshot, and README check passes through
  assert_no_exposure() before any file is written.
"""

from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import math
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

GITEA_BASE_URL = "https://gitea.shadowrend.com"
GITEA_HEATMAP_URL = f"{GITEA_BASE_URL}/activity/-/heatmap"
GITEA_API_BASE = f"{GITEA_BASE_URL}/api/v1"
DEFAULT_VAULT_GITEA_PATH = "secret/gitea/agent"
USER_AGENT = "M-Maciej-github-profile-sync/1.0 (+https://github.com/M-Maciej)"

# Generic secret & PII patterns (never hardcode private codenames or phone numbers in public code).
SECRET_PATTERNS = (
    (r"ghp_[A-Za-z0-9]{10,}", "GitHub classic PAT pattern"),
    (r"github_pat_[A-Za-z0-9_]{10,}", "GitHub fine-grained PAT pattern"),
    (r"hvs\.[A-Za-z0-9_-]{10,}", "Vault token pattern"),
    (r"\+\d{2}[\s-]?\d{3}[\s-]?\d{3}[\s-]?\d{3}", "phone number pattern"),
)

# Publicly allowed identifiers/words that may also happen to collide with generic
# short repo names if checked blindly (never private codenames!).
PUBLIC_ALLOWED_TOKENS = {
    "codalume",
    "waidrn",
    "codewhale",
    "quantabull",
    "gitea",
    "github",
    "hyprland",
    "hyprland-screenshot",
    "github-profile",
    "m-maciej",
    "rust",
    "python",
    "shell",
    "markdown",
    "hcl",
    "tex",
    "lua",
    "html",
    "javascript",
    "nomad",
    "consul",
    "vault",
    "patroni",
    "postgresql",
    "postgres",
    "docker",
    "linux",
    "arch",
    "math",
    "docs",
    "site",
    "infra",
    "home",
    "lab",
    "core",
    "api",
    "web",
    "test",
    "tests",
    "notes",
    "blog",
    "git",
    "ops",
    "cv",
    "stats",
    "tools",
    "scripts",
    "portfolio",
    "telemetry",
    "activity",
    "status",
    "shadowrend",  # only appears in explicitly public URL gitea.shadowrend.com
}

MONTHS = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
]

LANG_COLORS = {
    "Rust": "#38e8ff",
    "Markdown": "#a855f7",
    "Shell": "#34f5c5",
    "HCL": "#60a5fa",
    "Python": "#ffd166",
    "Other": "#94a3b8",
}

HEATMAP_PALETTE = {
    0: ("#141e36", "#273a5e"),
    1: ("#0e3a59", "#1d5c84"),
    2: ("#0b688c", "#1c94bd"),
    3: ("#0ea5c6", "#35cbe8"),
    4: ("#38e8ff", "#7ef3ff"),
    5: ("#72ffdf", "#b5ffee"),
}

FONT_SANS = (
    "'Space Grotesk', 'Inter', -apple-system, BlinkMacSystemFont, "
    "'Segoe UI', Roboto, Helvetica, Arial, sans-serif"
)
FONT_MONO = (
    "'IBM Plex Mono', 'JetBrains Mono', ui-monospace, SFMono-Regular, "
    "Menlo, Monaco, Consolas, monospace"
)


def fmt_int(n: int) -> str:
    return f"{int(n):,}"


def xml_esc(text: str) -> str:
    return html.escape(str(text), quote=True)


def load_vault_env() -> dict[str, str]:
    """Build subprocess env with VAULT_ADDR / VAULT_TOKEN loaded safely."""
    env = os.environ.copy()
    if env.get("VAULT_ADDR") and env.get("VAULT_TOKEN"):
        return env
    env_file_str = env.get("VAULT_ENV_FILE", "").strip()
    if env_file_str:
        env_path = Path(env_file_str).expanduser()
        if env_path.is_file():
            for raw_line in env_path.read_text(encoding="utf-8").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("export "):
                    line = line[len("export "):].strip()
                if "=" not in line:
                    continue
                key, val = line.split("=", 1)
                key = key.strip()
                val = val.strip().strip("'\"")
                if key in ("VAULT_ADDR", "VAULT_TOKEN", "VAULT_SKIP_VERIFY", "VAULT_CACERT"):
                    env.setdefault(key, val)
    return env


def resolve_gitea_token(vault_path: str) -> str | None:
    """Resolve Gitea API token from env or Vault without logging or saving it."""
    for env_key in ("GITEA_TOKEN", "GITEA_STATS_TOKEN"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val
    vault_bin = shutil.which("vault")
    if not vault_bin:
        return None
    env = load_vault_env()
    if not (env.get("VAULT_ADDR") and env.get("VAULT_TOKEN")):
        return None
    try:
        res = subprocess.run(
            [vault_bin, "kv", "get", "-field=token", vault_path],
            env=env,
            capture_output=True,
            text=True,
            timeout=12,
            check=False,
        )
    except Exception:
        return None
    if res.returncode != 0:
        return None
    tok = res.stdout.strip()
    return tok or None


def http_get_text(url: str, headers: dict[str, str] | None = None, timeout: int = 20) -> str:
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def parse_public_overview(page_html: str) -> dict[str, int]:
    """Parse canonical aggregate counters directly from gitea.shadowrend.com HTML."""
    def extract_int(pattern: str, label: str) -> int:
        m = re.search(pattern, page_html, flags=re.S | re.I)
        if not m:
            raise ValueError(f"Could not parse '{label}' from public Gitea overview HTML")
        return int(m.group(1).replace(",", "").strip())

    metrics = {
        "contributions_12m": extract_int(
            r'class="big-num"[^>]*>\s*([0-9,]+)\s*</div>', "contributions_12m"
        ),
        "repos_total": extract_int(
            r'class="stat-v"[^>]*>\s*([0-9,]+)\s*</div>\s*<div class="stat-k">\s*repositories',
            "repos_total",
        ),
        "repos_private": extract_int(
            r'<div class="stat-sub"><span[^>]*>\s*([0-9,]+)\s*</span>\s*priv',
            "repos_private",
        ),
        "repos_archived": extract_int(
            r'priv\s*·\s*<span[^>]*>\s*([0-9,]+)\s*</span>\s*arch',
            "repos_archived",
        ),
        "prs_total": extract_int(
            r'class="stat-v"[^>]*>\s*([0-9,]+)\s*</div>\s*<div class="stat-k">\s*pull requests',
            "prs_total",
        ),
        "prs_merged": extract_int(
            r'pull requests</div>\s*<div class="stat-sub"><span[^>]*>\s*([0-9,]+)\s*</span>\s*merged',
            "prs_merged",
        ),
        "pushes_total": extract_int(
            r'class="stat-v"[^>]*>\s*([0-9,]+)\s*</div>\s*<div class="stat-k">\s*git pushes',
            "pushes_total",
        ),
        "contributors_total": extract_int(
            r'class="stat-v"[^>]*>\s*([0-9,]+)\s*</div>\s*<div class="stat-k">\s*contributors',
            "contributors_total",
        ),
        "comments_total": extract_int(
            r'class="dock-val"[^>]*>\s*([0-9,]+)\s*</div>\s*<div class="dock-lbl">\s*comments',
            "comments_total",
        ),
        "comments_pr": extract_int(
            r'<div class="dock-lbl">\s*comments\s*</div>\s*<div class="dock-sub"><span[^>]*>\s*([0-9,]+)\s*</span>\s*PR',
            "comments_pr",
        ),
        "comments_issue": extract_int(
            r'PR\s*·\s*<span[^>]*>\s*([0-9,]+)\s*</span>\s*issue',
            "comments_issue",
        ),
        "issues_total": extract_int(
            r'class="dock-val"[^>]*>\s*([0-9,]+)\s*</div>\s*<div class="dock-lbl">\s*issues',
            "issues_total",
        ),
        "issues_closed": extract_int(
            r'<div class="dock-lbl">\s*issues\s*</div>\s*<div class="dock-sub"><span[^>]*>\s*([0-9,]+)\s*</span>\s*closed',
            "issues_closed",
        ),
        "accounts_total": extract_int(
            r'class="dock-val"[^>]*>\s*([0-9,]+)\s*</div>\s*<div class="dock-lbl">\s*accounts',
            "accounts_total",
        ),
        "tags_total": extract_int(
            r'class="dock-val"[^>]*>\s*([0-9,]+)\s*</div>\s*<div class="dock-lbl">\s*git tags',
            "tags_total",
        ),
        "all_time_events": extract_int(
            r'class="dock-val"[^>]*>\s*([0-9,]+)\s*</div>\s*<div class="dock-lbl">\s*all-time events',
            "all_time_events",
        ),
    }
    return metrics


def fetch_heatmap_daily() -> dict[str, Any]:
    """Fetch public /activity/-/heatmap JSON and aggregate to daily UTC counts."""
    raw = http_get_text(GITEA_HEATMAP_URL)
    payload = json.loads(raw)
    rows = payload.get("heatmapData") or []
    daily: dict[str, int] = {}
    max_ts = 0
    min_ts = None
    for row in rows:
        if not isinstance(row, list) or len(row) < 2:
            continue
        ts = int(row[0] or 0)
        cnt = int(row[1] or 0)
        if ts <= 0:
            continue
        if ts > max_ts:
            max_ts = ts
        if min_ts is None or ts < min_ts:
            min_ts = ts
        day_key = dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).strftime("%Y-%m-%d")
        daily[day_key] = daily.get(day_key, 0) + cnt

    today_utc = dt.datetime.now(tz=dt.timezone.utc).date()
    if max_ts > 0:
        latest_event_date = dt.datetime.fromtimestamp(max_ts, tz=dt.timezone.utc).date()
        max_day = max(today_utc, latest_event_date)
    else:
        latest_event_date = today_utc
        max_day = today_utc

    min_day = (
        dt.datetime.fromtimestamp(min_ts, tz=dt.timezone.utc).date()
        if min_ts is not None
        else max_day - dt.timedelta(days=180)
    )

    cutoff_30d = latest_event_date - dt.timedelta(days=29)
    events_30d = sum(
        cnt
        for k, cnt in daily.items()
        if dt.date.fromisoformat(k) >= cutoff_30d
    )
    active_days = sum(1 for cnt in daily.values() if cnt > 0)
    peak_day_events = max(daily.values(), default=0)

    return {
        "daily": dict(sorted(daily.items())),
        "latest_event_date": latest_event_date.isoformat(),
        "first_event_date": min_day.isoformat(),
        "max_day": max_day.isoformat(),
        "events_30d": events_30d,
        "active_days": active_days,
        "peak_day_events": peak_day_events,
    }


def fetch_gitea_api_aggregates(
    token: str | None,
) -> tuple[float | None, dict[str, int] | None, list[str]]:
    """Fetch aggregate size (GB) & primary language counts; keep repo names in memory ONLY for leak-guard."""
    if not token:
        return None, None, []

    headers = {"Authorization": f"token {token}"}
    total_size_kb = 0
    lang_raw: dict[str, int] = {}
    private_names_for_guard: list[str] = []

    page = 1
    while True:
        url = f"{GITEA_API_BASE}/repos/search?limit=50&page={page}"
        data = json.loads(http_get_text(url, headers=headers))
        repos = data.get("data") or []
        if not repos:
            break
        for repo in repos:
            total_size_kb += int(repo.get("size") or 0)
            lang = (repo.get("language") or "").strip() or "Other"
            lang_raw[lang] = lang_raw.get(lang, 0) + 1
            if repo.get("private", True):
                name = (repo.get("name") or "").strip()
                if name:
                    private_names_for_guard.append(name)
        if len(repos) < 50:
            break
        page += 1

    total_size_gb = round(total_size_kb / (1024.0 * 1024.0), 2)

    # Collapse into top 5 primary languages + Other for clean presentation
    featured = ["Rust", "Markdown", "Shell", "HCL", "Python"]
    lang_summary: dict[str, int] = {}
    other_sum = 0
    for lang, cnt in lang_raw.items():
        if lang in featured:
            lang_summary[lang] = lang_summary.get(lang, 0) + cnt
        else:
            other_sum += cnt
    ordered = {
        k: lang_summary.get(k, 0)
        for k in sorted(featured, key=lambda x: (-lang_summary.get(x, 0), x))
        if lang_summary.get(k, 0) > 0
    }
    if other_sum > 0:
        ordered["Other"] = other_sum

    return total_size_gb, ordered, private_names_for_guard


def compute_heatmap_layout(daily: dict[str, int], max_day_iso: str, weeks: int = 26) -> dict[str, Any]:
    """Match gitea.shadowrend.com hypr-activity.js quantile thresholds & 26w calendar grid."""
    max_day = dt.date.fromisoformat(max_day_iso)
    # Sunday=0 .. Saturday=6 (matching JS getUTCDay())
    js_dow = (max_day.weekday() + 1) % 7
    end_sat = max_day + dt.timedelta(days=(6 - js_dow))
    start_sun = end_sat - dt.timedelta(days=(weeks * 7 - 1))

    vals = sorted(v for v in daily.values() if v > 0)
    if vals:
        def pct(p: float) -> int:
            return vals[int(math.floor(p * (len(vals) - 1)))]
        thresholds = [pct(0.22), pct(0.48), pct(0.74), pct(0.90)]
    else:
        thresholds = [1, 2, 3, 4]

    def level_for(v: int) -> int:
        if v <= 0:
            return 0
        if v <= thresholds[0]:
            return 1
        if v <= thresholds[1]:
            return 2
        if v <= thresholds[2]:
            return 3
        if v <= thresholds[3]:
            return 4
        return 5

    columns: list[list[dict[str, Any]]] = []
    month_marks: list[tuple[int, str]] = []
    weekly_totals: list[int] = []
    last_month = -1

    for w in range(weeks):
        wk_start = start_sun + dt.timedelta(days=w * 7)
        if wk_start.month != last_month:
            month_marks.append((w, MONTHS[wk_start.month - 1]))
            last_month = wk_start.month
        col: list[dict[str, Any]] = []
        wk_sum = 0
        for d in range(7):
            day = wk_start + dt.timedelta(days=d)
            key = day.isoformat()
            is_future = day > max_day
            cnt = 0 if is_future else int(daily.get(key, 0))
            wk_sum += cnt
            col.append({
                "date": key,
                "count": cnt,
                "future": is_future,
                "level": -1 if is_future else level_for(cnt),
            })
        columns.append(col)
        weekly_totals.append(wk_sum)

    # Filter crowded consecutive month marks (< 2 columns apart)
    clean_months: list[tuple[int, str]] = []
    for idx, (col_idx, m_name) in enumerate(month_marks):
        if idx + 1 < len(month_marks) and (month_marks[idx + 1][0] - col_idx) < 2:
            continue
        clean_months.append((col_idx, m_name))

    # Cava 26-bar spectrum using exact log1p interpolation from hypr-activity.js
    n_bars = 26
    n_src = len(weekly_totals)
    logs = [math.log1p(t) for t in weekly_totals]
    max_log = max(logs + [1.0])
    cava_pcts: list[int] = []
    for i in range(n_bars):
        pos = (i * (n_src - 1) / (n_bars - 1)) if n_src > 1 else 0.0
        lo = int(math.floor(pos))
        hi = min(n_src - 1, lo + 1)
        frac = pos - lo
        val = logs[lo] * (1.0 - frac) + logs[hi] * frac
        pct_val = max(10, min(100, int(round((val / max_log) * 100.0))))
        cava_pcts.append(pct_val)

    return {
        "columns": columns,
        "months": clean_months,
        "cava_pcts": cava_pcts,
        "weeks": weeks,
    }


def assert_no_exposure(
    texts: dict[str, str],
    private_repo_names: list[str],
    extra_forbidden: list[str] | None = None,
) -> None:
    """Fail-closed privacy & policy guard: refuse to write if any secret/private name leaks."""
    violations: list[str] = []

    for fname, content in texts.items():
        for pattern, label in SECRET_PATTERNS:
            if re.search(pattern, content):
                violations.append(f"{fname}: matched forbidden {label}")

        lower = content.lower()
        for term in extra_forbidden or []:
            clean_term = term.strip().lower()
            if clean_term and clean_term in lower:
                violations.append(f"{fname}: matched policy-blocked term (len={len(clean_term)})")

        # Guard against any private repository name from Gitea API
        for repo_name in private_repo_names:
            clean = repo_name.strip()
            if not clean:
                continue
            low_repo = clean.lower()
            if low_repo in PUBLIC_ALLOWED_TOKENS:
                continue
            # Very short (< 3 char) names matched strictly case-sensitively
            flags = 0 if len(clean) < 3 else re.IGNORECASE
            pat = r"(?<![A-Za-z0-9_.-])" + re.escape(clean) + r"(?![A-Za-z0-9_.-])"
            if re.search(pat, content, flags=flags):
                violations.append(f"{fname}: private repository name leaked (len={len(clean)})")

    if violations:
        raise SystemExit(
            "PRIVACY/POLICY GUARD TRIPPED — refusing to write output files:\n  - "
            + "\n  - ".join(violations[:15])
        )


def render_hero_svg(snap: dict[str, Any]) -> str:
    m = snap["metrics"]
    latest_date = snap["heatmap"]["latest_event_date"]
    repos_str = fmt_int(m["repos_total"])
    events_str = fmt_int(m["all_time_events"])

    # Stack pills (carefully measured to fit x=26..534 with generous padding)
    pills = [
        ("Rust", 46, "#38e8ff"),
        ("Python", 58, "#ffd166"),
        ("C/C++", 54, "#c084fc"),
        ("PostgreSQL", 82, "#60a5fa"),
        ("Nomad · Vault HA", 116, "#34f5c5"),
        ("CI Oracles · MCP", 116, "#38e8ff"),
    ]
    pill_svgs: list[str] = []
    px = 26
    for label, pw, accent in pills:
        pill_svgs.append(
            f'<rect x="{px}" y="226" width="{pw}" height="22" rx="6" '
            f'fill="#0a1428" stroke="{accent}" stroke-opacity="0.42" stroke-width="1"/>'
            f'<text x="{px + pw / 2:.1f}" y="240.5" text-anchor="middle" '
            f'font-family="{FONT_MONO}" font-size="9.5" font-weight="600" fill="#d9ecff">'
            f'{xml_esc(label)}</text>'
        )
        px += pw + 6

    swatches = [
        ("#0f172a", "#334155"),
        ("#ff5f7e", "#ff5f7e"),
        ("#34f5c5", "#34f5c5"),
        ("#ffd166", "#ffd166"),
        ("#38e8ff", "#38e8ff"),
        ("#c084fc", "#c084fc"),
        ("#60a5fa", "#60a5fa"),
        ("#f1f5f9", "#f1f5f9"),
    ]
    swatch_svgs: list[str] = []
    sx = 566
    for fill_c, stroke_c in swatches:
        swatch_svgs.append(
            f'<rect x="{sx}" y="228" width="10" height="10" rx="2.5" '
            f'fill="{fill_c}" stroke="{stroke_c}" stroke-opacity="0.45" stroke-width="0.8"/>'
        )
        sx += 15

    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 920 296" width="920" height="296" role="img" aria-label="Maciej Mionskowski — AI Systems Operator, Agent Harness and Distributed Infrastructure Architect, Math PhD Candidate">
  <title>Maciej Mionskowski — AI Systems Operator &amp; Distributed Infrastructure Architect</title>
  <defs>
    <linearGradient id="h-border" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#38e8ff"/>
      <stop offset="48%" stop-color="#34f5c5"/>
      <stop offset="100%" stop-color="#a855f7"/>
    </linearGradient>
    <linearGradient id="h-sec-border" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#38e8ff" stop-opacity="0.65"/>
      <stop offset="100%" stop-color="#a855f7" stop-opacity="0.58"/>
    </linearGradient>
    <linearGradient id="h-ws-active" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#38e8ff"/>
      <stop offset="100%" stop-color="#34f5c5"/>
    </linearGradient>
    <linearGradient id="h-name-grad" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#ffffff"/>
      <stop offset="68%" stop-color="#eaf6ff"/>
      <stop offset="100%" stop-color="#9beeff"/>
    </linearGradient>
    <linearGradient id="h-scan" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#38e8ff" stop-opacity="0"/>
      <stop offset="50%" stop-color="#38e8ff" stop-opacity="0.09"/>
      <stop offset="100%" stop-color="#34f5c5" stop-opacity="0"/>
    </linearGradient>
    <radialGradient id="h-glow-tl" cx="16%" cy="22%" r="48%">
      <stop offset="0%" stop-color="#38e8ff" stop-opacity="0.16"/>
      <stop offset="100%" stop-color="#060913" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="h-glow-tr" cx="85%" cy="20%" r="46%">
      <stop offset="0%" stop-color="#a855f7" stop-opacity="0.17"/>
      <stop offset="100%" stop-color="#060913" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="h-glow-bm" cx="48%" cy="94%" r="42%">
      <stop offset="0%" stop-color="#34f5c5" stop-opacity="0.11"/>
      <stop offset="100%" stop-color="#060913" stop-opacity="0"/>
    </radialGradient>
    <pattern id="h-dots" width="18" height="18" patternUnits="userSpaceOnUse">
      <circle cx="2" cy="2" r="0.85" fill="#7dd3fc" opacity="0.12"/>
    </pattern>
    <clipPath id="h-clip">
      <rect x="2" y="2" width="916" height="292" rx="16"/>
    </clipPath>
    <filter id="h-mint-glow" x="-60%" y="-60%" width="220%" height="220%">
      <feGaussianBlur stdDeviation="2.5" result="b"/>
      <feMerge>
        <feMergeNode in="b"/>
        <feMergeNode in="SourceGraphic"/>
      </feMerge>
    </filter>
    <filter id="h-arch-glow" x="-40%" y="-40%" width="180%" height="180%">
      <feGaussianBlur stdDeviation="1.8" result="b"/>
      <feMerge>
        <feMergeNode in="b"/>
        <feMergeNode in="SourceGraphic"/>
      </feMerge>
    </filter>
  </defs>

  <style>
    .live-dot {{
      transform-box: fill-box;
      transform-origin: center;
      animation: livePulse 2.4s ease-in-out infinite;
    }}
    .live-ring {{
      transform-box: fill-box;
      transform-origin: center;
      animation: ringExpand 2.4s ease-out infinite;
    }}
    .border-glow {{
      animation: borderBreath 4.8s ease-in-out infinite;
    }}
    .scanline {{
      animation: scanSweep 7.5s linear infinite;
    }}
    @keyframes livePulse {{
      0%, 100% {{ opacity: 1; transform: scale(1); }}
      50% {{ opacity: 0.55; transform: scale(0.84); }}
    }}
    @keyframes ringExpand {{
      0% {{ opacity: 0.72; transform: scale(0.8); }}
      80%, 100% {{ opacity: 0; transform: scale(2.35); }}
    }}
    @keyframes borderBreath {{
      0%, 100% {{ opacity: 0.32; }}
      50% {{ opacity: 0.78; }}
    }}
    @keyframes scanSweep {{
      0% {{ transform: translateX(-280px); }}
      100% {{ transform: translateX(1040px); }}
    }}
    @media (prefers-reduced-motion: reduce) {{
      .live-dot, .live-ring, .border-glow, .scanline {{ animation: none !important; }}
    }}
  </style>

  <!-- Base canvas & glassmorphic lighting -->
  <g clip-path="url(#h-clip)">
    <rect x="2" y="2" width="916" height="292" fill="#060913"/>
    <rect x="2" y="2" width="916" height="292" fill="url(#h-glow-tl)"/>
    <rect x="2" y="2" width="916" height="292" fill="url(#h-glow-tr)"/>
    <rect x="2" y="2" width="916" height="292" fill="url(#h-glow-bm)"/>
    <rect x="2" y="2" width="916" height="292" fill="url(#h-dots)"/>
    <rect class="scanline" x="0" y="2" width="240" height="292" fill="url(#h-scan)"/>
  </g>

  <!-- Outer neon gradient border -->
  <rect class="border-glow" x="2" y="2" width="916" height="292" rx="16" fill="none" stroke="url(#h-border)" stroke-width="3.2" opacity="0.45"/>
  <rect x="2" y="2" width="916" height="292" rx="16" fill="none" stroke="url(#h-border)" stroke-width="1.5"/>

  <!-- Top Hyprland Waybar -->
  <!-- Left pill: workspaces -->
  <rect x="20" y="16" width="194" height="28" rx="14" fill="#0a1226" stroke="#6edcff" stroke-opacity="0.28" stroke-width="1"/>
  <path d="M36 22.8 C36 22.8 31.8 27.6 31.8 30.6 C31.8 33.0 33.7 34.9 36 34.9 C38.3 34.9 40.2 33.0 40.2 30.6 C40.2 27.6 36 22.8 36 22.8 Z" fill="none" stroke="url(#h-ws-active)" stroke-width="1.7" stroke-linejoin="round"/>
  <rect x="48" y="21" width="24" height="18" rx="9" fill="url(#h-ws-active)"/>
  <text x="60" y="33.5" text-anchor="middle" font-family="{FONT_MONO}" font-size="10" font-weight="700" fill="#05101c">1</text>
  <circle cx="84" cy="30" r="8.5" fill="#82c8ff" fill-opacity="0.14"/>
  <text x="84" y="33.5" text-anchor="middle" font-family="{FONT_MONO}" font-size="9.5" font-weight="600" fill="#b7dcff">2</text>
  <text x="103" y="33.5" text-anchor="middle" font-family="{FONT_MONO}" font-size="9.5" font-weight="600" fill="#7c9fc4">3</text>
  <text x="120" y="33.5" text-anchor="middle" font-family="{FONT_MONO}" font-size="9.5" font-weight="600" fill="#7c9fc4">4</text>
  <text x="134" y="33.5" font-family="{FONT_MONO}" font-size="10" fill="#466284">|</text>
  <text x="145" y="33.5" font-family="{FONT_MONO}" font-size="10.5" font-weight="700" fill="#38e8ff">hyprland</text>

  <!-- Center pill: live endpoints -->
  <rect x="270" y="16" width="380" height="28" rx="14" fill="#0a1226" stroke="#6edcff" stroke-opacity="0.28" stroke-width="1"/>
  <circle class="live-ring" cx="289" cy="30" r="3.6" fill="none" stroke="#34f5c5" stroke-width="1.2"/>
  <circle class="live-dot" cx="289" cy="30" r="3.6" fill="#34f5c5" filter="url(#h-mint-glow)"/>
  <text x="303" y="33.8" font-family="{FONT_MONO}" font-size="10.4" font-weight="600"><tspan fill="#eaf4ff">gitea.shadowrend.com</tspan><tspan dx="7" fill="#56789c">·</tspan><tspan dx="7" fill="#34f5c5">codalume.com</tspan><tspan dx="7" fill="#56789c">·</tspan><tspan dx="7" fill="#38e8ff">waidrn.com</tspan></text>

  <!-- Right pill: live CTA indicator -->
  <rect x="738" y="16" width="162" height="28" rx="14" fill="#0c2235" stroke="#34f5c5" stroke-opacity="0.56" stroke-width="1.1"/>
  <circle class="live-dot" cx="755" cy="30" r="3.4" fill="#34f5c5" filter="url(#h-mint-glow)"/>
  <text x="767" y="33.8" font-family="{FONT_MONO}" font-size="9.8" font-weight="700" fill="#eaf8ff" letter-spacing="0.4">LIVE TELEMETRY ↗</text>

  <!-- Left Profile Column -->
  <rect x="26" y="60" width="298" height="22" rx="11" fill="#0a1b2d" stroke="#34f5c5" stroke-opacity="0.40" stroke-width="1"/>
  <circle class="live-dot" cx="40" cy="71" r="3" fill="#34f5c5"/>
  <text x="51" y="74.5" font-family="{FONT_MONO}" font-size="9.3" font-weight="700" fill="#72ffdf" letter-spacing="0.3">SZCZECIN, POLAND · REMOTE PL / EU / GLOBAL</text>

  <text x="26" y="120" font-family="{FONT_SANS}" font-size="34" font-weight="700" fill="url(#h-name-grad)" letter-spacing="-0.6">Maciej Mionskowski</text>

  <text x="26" y="146" font-family="{FONT_SANS}" font-size="12.4" font-weight="600" fill="#38e8ff">AI Systems Operator · Agent Harness &amp; Distributed Infrastructure Architect</text>
  <text x="26" y="167" font-family="{FONT_MONO}" font-size="11.2" font-weight="600" fill="#b7dcff">Math PhD Candidate (University of Szczecin) · IJNT 2026 Author</text>

  <text x="26" y="194" font-family="{FONT_SANS}" font-size="11.4" fill="#9bc0e6">Directing multi-agent fleets with deterministic compiler/test-oracle CI gates,</text>
  <text x="26" y="211" font-family="{FONT_SANS}" font-size="11.4" fill="#9bc0e6">self-hosted Nomad/Consul/Vault HA clusters &amp; peer-reviewed number theory.</text>

  <!-- Stack pills -->
  {''.join(pill_svgs)}

  <!-- Right kitty - fastfetch glass window -->
  <rect x="550" y="56" width="350" height="196" rx="12" fill="#081022" fill-opacity="0.94" stroke="url(#h-sec-border)" stroke-width="1.2"/>
  <path d="M550 68 Q550 56 562 56 L888 56 Q900 56 900 68 L900 81 L550 81 Z" fill="#ffffff" fill-opacity="0.035"/>
  <line x1="550" y1="81" x2="900" y2="81" stroke="#8cd2ff" stroke-opacity="0.14" stroke-width="1"/>

  <circle cx="566" cy="68.5" r="3.6" fill="#ff5f7e"/>
  <circle cx="578" cy="68.5" r="3.6" fill="#ffd166"/>
  <circle cx="590" cy="68.5" r="3.6" fill="#34f5c5"/>
  <text x="603" y="72" font-family="{FONT_MONO}" font-size="10.2" font-weight="600" fill="#cde4ff">kitty — fastfetch</text>
  <text x="886" y="72" text-anchor="end" font-family="{FONT_MONO}" font-size="9.8" fill="#7aa4cc">zsh</text>

  <!-- Prompt line -->
  <text x="564" y="99" font-family="{FONT_MONO}" font-size="10" fill="#bedeff"><tspan fill="#34f5c5" font-weight="700">maciej</tspan><tspan fill="#7fa8d4">@</tspan><tspan fill="#38e8ff" font-weight="700">homelab</tspan><tspan dx="6" fill="#c084fc" font-weight="700">~</tspan><tspan dx="6" fill="#dcecff">$ fastfetch</tspan></text>

  <!-- Arch x Hypr emblem -->
  <g transform="translate(563, 114) scale(0.76)">
    <path d="M32 6 C28 16 24 23 18 33 C13 42 9 49 6 56 C14 51 22 49 28 49 C26.8 45.2 27.6 40.5 32 38 C36.4 40.5 37.2 45.2 36 49 C42 49 50 51 58 56 C55 49 51 42 46 33 C40 23 36 16 32 6 Z" stroke="url(#h-border)" stroke-width="2.6" fill="#38e8ff" fill-opacity="0.10" filter="url(#h-arch-glow)" stroke-linejoin="round"/>
    <circle cx="32" cy="27" r="3.4" fill="#72ffdf"/>
  </g>
  <text x="587" y="176" text-anchor="middle" font-family="{FONT_MONO}" font-size="7.6" font-weight="700" fill="#38e8ff" letter-spacing="0.9">ARCH×HYPR</text>

  <!-- Fastfetch key-value rows -->
  <g font-family="{FONT_MONO}" font-size="9.8">
    <text x="626" y="121" font-weight="700" fill="#38e8ff">fleet</text>
    <text x="666" y="121" fill="#e4f0ff">up to 80 agents · 150B+ tok</text>

    <text x="626" y="138" font-weight="700" fill="#38e8ff">forge</text>
    <text x="666" y="138" fill="#e4f0ff">{xml_esc(repos_str)} priv repos · {xml_esc(events_str)} ev</text>

    <text x="626" y="155" font-weight="700" fill="#38e8ff">infra</text>
    <text x="666" y="155" fill="#e4f0ff">10–15 servers · Nomad/Vault</text>

    <text x="626" y="172" font-weight="700" fill="#38e8ff">gates</text>
    <text x="666" y="172" fill="#e4f0ff">CI Oracles · Review Councils</text>

    <text x="626" y="189" font-weight="700" fill="#38e8ff">paper</text>
    <text x="666" y="189" fill="#e4f0ff">IJNT 2026 (unassisted math)</text>

    <text x="626" y="206" font-weight="700" fill="#38e8ff">live</text>
    <text x="666" y="206" font-weight="700" fill="#34f5c5">gitea.shadowrend.com ↗</text>
  </g>

  <!-- Terminal bottom palette row -->
  <line x1="564" y1="219" x2="886" y2="219" stroke="#82c8ff" stroke-opacity="0.14" stroke-width="1"/>
  {''.join(swatch_svgs)}
  <text x="886" y="236.5" text-anchor="end" font-family="{FONT_MONO}" font-size="9" fill="#89b0d8">6+ systems · HA</text>

  <!-- Bottom footer strip -->
  <line x1="22" y1="264" x2="898" y2="264" stroke="#7dd3fc" stroke-opacity="0.12" stroke-width="1"/>
  <text x="26" y="280.5" font-family="{FONT_MONO}" font-size="9.2" fill="#739ac2">PRIVATE FORGE AGGREGATES ONLY · ZERO REPO NAMES EXPOSED · CLICK TO INSPECT LIVE</text>
  <text x="894" y="280.5" text-anchor="end" font-family="{FONT_MONO}" font-size="9.2" font-weight="600" fill="#72ffdf">latest event: {xml_esc(latest_date)}</text>
</svg>
'''


def render_cta_svg(snap: dict[str, Any]) -> str:
    events_str = fmt_int(snap["metrics"]["all_time_events"])
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 920 62" width="920" height="62" role="img" aria-label="Open Full Interactive Live Telemetry at gitea.shadowrend.com">
  <title>Open Full Interactive Live Telemetry -&gt; gitea.shadowrend.com</title>
  <defs>
    <linearGradient id="c-border" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#38e8ff"/>
      <stop offset="50%" stop-color="#34f5c5"/>
      <stop offset="100%" stop-color="#a855f7"/>
    </linearGradient>
    <linearGradient id="c-bg" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#071326"/>
      <stop offset="50%" stop-color="#091a30"/>
      <stop offset="100%" stop-color="#11102a"/>
    </linearGradient>
    <linearGradient id="c-scan" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#34f5c5" stop-opacity="0"/>
      <stop offset="50%" stop-color="#38e8ff" stop-opacity="0.14"/>
      <stop offset="100%" stop-color="#a855f7" stop-opacity="0"/>
    </linearGradient>
    <clipPath id="c-clip">
      <rect x="2" y="2" width="916" height="58" rx="13"/>
    </clipPath>
    <filter id="c-glow" x="-60%" y="-60%" width="220%" height="220%">
      <feGaussianBlur stdDeviation="2.4" result="b"/>
      <feMerge>
        <feMergeNode in="b"/>
        <feMergeNode in="SourceGraphic"/>
      </feMerge>
    </filter>
  </defs>
  <style>
    .c-dot {{
      transform-box: fill-box;
      transform-origin: center;
      animation: cPulse 2.2s ease-in-out infinite;
    }}
    .c-scan {{
      animation: cSweep 5.5s linear infinite;
    }}
    @keyframes cPulse {{
      0%, 100% {{ opacity: 1; transform: scale(1); }}
      50% {{ opacity: 0.5; transform: scale(0.84); }}
    }}
    @keyframes cSweep {{
      0% {{ transform: translateX(-220px); }}
      100% {{ transform: translateX(1020px); }}
    }}
    @media (prefers-reduced-motion: reduce) {{
      .c-dot, .c-scan {{ animation: none !important; }}
    }}
  </style>

  <g clip-path="url(#c-clip)">
    <rect x="2" y="2" width="916" height="58" fill="url(#c-bg)"/>
    <rect class="c-scan" x="0" y="2" width="200" height="58" fill="url(#c-scan)"/>
  </g>
  <rect x="2" y="2" width="916" height="58" rx="13" fill="none" stroke="url(#c-border)" stroke-width="1.5"/>

  <circle class="c-dot" cx="30" cy="31" r="4.5" fill="#34f5c5" filter="url(#c-glow)"/>
  <text x="48" y="35.5" font-family="{FONT_SANS}" font-size="14.5" font-weight="700" fill="#f4f9ff">Open Full Interactive Live Telemetry<tspan dx="12" font-family="{FONT_MONO}" font-size="15" font-weight="700" fill="#34f5c5">→</tspan><tspan dx="12" font-family="{FONT_MONO}" font-size="14" font-weight="700" fill="#38e8ff">gitea.shadowrend.com</tspan></text>

  <rect x="698" y="17" width="202" height="28" rx="14" fill="#0c263a" stroke="#34f5c5" stroke-opacity="0.58" stroke-width="1"/>
  <text x="799" y="34.5" text-anchor="middle" font-family="{FONT_MONO}" font-size="9.8" font-weight="700" fill="#72ffdf">{xml_esc(events_str)} LIVE EVENTS ↗</text>
</svg>
'''


def render_telemetry_svg(snap: dict[str, Any]) -> str:
    m = snap["metrics"]
    hm = snap["heatmap"]
    size_gb = snap["total_size_gb"]
    languages: dict[str, int] = snap["languages"]

    layout = compute_heatmap_layout(hm["daily"], hm["max_day"], weeks=26)
    columns = layout["columns"]
    month_marks = layout["months"]
    cava_pcts = layout["cava_pcts"]

    # Render heatmap month headers + 26x7 grid cells inside Left Panel (x=22..558, y=120..294)
    grid_x0 = 66.0
    grid_y0 = 144.0
    pitch = 18.0
    cell_sz = 14.4

    month_svgs: list[str] = []
    for col_idx, m_name in month_marks:
        mx = grid_x0 + col_idx * pitch
        month_svgs.append(
            f'<text x="{mx:.1f}" y="137" font-family="{FONT_MONO}" font-size="9.5" '
            f'fill="#97bfe8">{xml_esc(m_name)}</text>'
        )

    cell_svgs: list[str] = []
    for w_idx, col in enumerate(columns):
        cx = grid_x0 + w_idx * pitch
        for d_idx, cell in enumerate(col):
            cy = grid_y0 + d_idx * pitch
            if cell["future"]:
                cell_svgs.append(
                    f'<rect x="{cx:.1f}" y="{cy:.1f}" width="{cell_sz:.1f}" height="{cell_sz:.1f}" '
                    f'rx="3" fill="#ffffff" fill-opacity="0.025" stroke="#96c8ff" '
                    f'stroke-opacity="0.12" stroke-width="0.7" stroke-dasharray="2,2"/>'
                )
            else:
                lv = cell["level"]
                fill_c, stroke_c = HEATMAP_PALETTE[lv]
                cls = ""
                if lv == 5:
                    cls = ' class="hm-lv5"'
                elif lv == 4:
                    cls = ' class="hm-lv4"'
                filt = ' filter="url(#t-cell-glow)"' if lv >= 4 else ""
                cell_svgs.append(
                    f'<rect{cls} x="{cx:.1f}" y="{cy:.1f}" width="{cell_sz:.1f}" height="{cell_sz:.1f}" '
                    f'rx="3" fill="{fill_c}" stroke="{stroke_c}" stroke-opacity="0.55" '
                    f'stroke-width="0.7"{filt}><title>{xml_esc(cell["date"])}: '
                    f'{fmt_int(cell["count"])} events</title></rect>'
                )

    # Heatmap legend swatches
    legend_svgs: list[str] = []
    lx = 432.0
    for lv in range(6):
        fill_c, stroke_c = HEATMAP_PALETTE[lv]
        legend_svgs.append(
            f'<rect x="{lx:.1f}" y="275.5" width="9.5" height="9.5" rx="2.2" '
            f'fill="{fill_c}" stroke="{stroke_c}" stroke-opacity="0.6" stroke-width="0.6"/>'
        )
        lx += 13.0

    # Render cava 26w spectrum bars inside Right Panel (x=572..898, y=120..294)
    cava_svgs: list[str] = []
    cava_x0 = 588.0
    cava_base_y = 228.0
    cava_max_h = 74.0
    bar_w = 8.0
    bar_step = 11.45
    for idx, pct in enumerate(cava_pcts):
        bh = max(7.0, round(cava_max_h * (pct / 100.0), 1))
        bx = cava_x0 + idx * bar_step
        by = cava_base_y - bh
        delay = f"{(idx % 9) * 0.22:.2f}s"
        cava_svgs.append(
            f'<rect class="cava-bar" style="animation-delay:{delay}" '
            f'x="{bx:.1f}" y="{by:.1f}" width="{bar_w:.1f}" height="{bh:.1f}" '
            f'rx="2.5" fill="url(#t-cava-grad)" opacity="0.92"/>'
        )

    # KPI Cards (2 rows x 4 cards)
    issues_pct = int(round((m["issues_closed"] / m["issues_total"]) * 100)) if m["issues_total"] else 0
    prs_pct = int(round((m["prs_merged"] / m["prs_total"]) * 100)) if m["prs_total"] else 0

    kpi_rows = [
        [
            (fmt_int(m["repos_total"]), "repositories", f"{fmt_int(m['repos_private'])} priv · {size_gb:.2f} GB", "#38e8ff"),
            (fmt_int(m["prs_total"]), "pull requests", f"{fmt_int(m['prs_merged'])} merged ({prs_pct}%)", "#34f5c5"),
            (fmt_int(m["pushes_total"]), "git pushes", f"all branches · {fmt_int(m['contributors_total'])} contrib", "#a855f7"),
            (fmt_int(m["comments_total"]), "review comments", f"{fmt_int(m['comments_pr'])} PR · {fmt_int(m['comments_issue'])} issue", "#38e8ff"),
        ],
        [
            (fmt_int(m["issues_total"]), "issues tracked", f"{fmt_int(m['issues_closed'])} closed ({issues_pct}%)", "#34f5c5"),
            (fmt_int(m["tags_total"]), "git tags", "versioned releases", "#60a5fa"),
            ("150B+", "tokens orchestrated", "up to 80 parallel agents", "#ffd166"),
            ("10–15", "HA cluster servers", "Nomad · Vault · Patroni", "#c084fc"),
        ],
    ]

    kpi_svgs: list[str] = []
    for r_idx, row in enumerate(kpi_rows):
        cy = 306 + r_idx * 90
        for c_idx, (val, lbl, sub, accent) in enumerate(row):
            cx = 22 + c_idx * 222
            kpi_svgs.append(
                f'<rect x="{cx}" y="{cy}" width="210" height="78" rx="10" '
                f'fill="#091124" stroke="#69cdff" stroke-opacity="0.20" stroke-width="1"/>'
                f'<rect x="{cx + 12}" y="{cy + 0.5}" width="44" height="2" rx="1" fill="{accent}" opacity="0.85"/>'
                f'<text x="{cx + 14}" y="{cy + 31}" font-family="{FONT_SANS}" font-size="22" '
                f'font-weight="700" fill="#f2f8ff">{xml_esc(val)}</text>'
                f'<text x="{cx + 14}" y="{cy + 50}" font-family="{FONT_MONO}" font-size="10.2" '
                f'font-weight="600" fill="#a7d2f8">{xml_esc(lbl)}</text>'
                f'<text x="{cx + 14}" y="{cy + 66}" font-family="{FONT_MONO}" font-size="9.2" '
                f'fill="#7ea3c8">{xml_esc(sub)}</text>'
            )

    # Language Distribution bar + 6 language chips
    lang_total = sum(languages.values()) or 1
    bar_x = 38.0
    bar_total_w = 844.0
    seg_svgs: list[str] = []
    chip_svgs: list[str] = []

    lang_items = list(languages.items())[:6]
    cur_x = bar_x
    for idx, (lang, cnt) in enumerate(lang_items):
        frac = cnt / lang_total
        seg_w = (bar_x + bar_total_w - cur_x) if idx == len(lang_items) - 1 else round(bar_total_w * frac, 2)
        color = LANG_COLORS.get(lang, "#94a3b8")
        seg_svgs.append(
            f'<rect class="lang-seg" x="{cur_x:.2f}" y="522" width="{max(seg_w, 2.0):.2f}" height="12" '
            f'fill="{color}"/>'
        )
        cur_x += seg_w

        # Chip underneath (6 evenly distributed across 844px: width=134, gap=8)
        chip_w = (bar_total_w - (len(lang_items) - 1) * 8.0) / len(lang_items)
        ch_x = bar_x + idx * (chip_w + 8.0)
        pct_str = f"{(cnt / lang_total) * 100:.1f}%"
        chip_svgs.append(
            f'<rect x="{ch_x:.1f}" y="546" width="{chip_w:.1f}" height="52" rx="8" '
            f'fill="#091327" stroke="{color}" stroke-opacity="0.28" stroke-width="1"/>'
            f'<circle cx="{ch_x + 14:.1f}" cy="563" r="4" fill="{color}"/>'
            f'<text x="{ch_x + 25:.1f}" y="566.5" font-family="{FONT_SANS}" font-size="11.5" '
            f'font-weight="700" fill="#eef7ff">{xml_esc(lang)}</text>'
            f'<text x="{ch_x + 12:.1f}" y="586" font-family="{FONT_MONO}" font-size="9.2" '
            f'fill="#9bc2e8">{fmt_int(cnt)} repos<tspan dx="5" fill="#56789c">·</tspan><tspan dx="5" fill="{color}" font-weight="700">{pct_str}</tspan></text>'
        )

    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 920 634" width="920" height="634" role="img" aria-label="Live Private Gitea Telemetry from gitea.shadowrend.com">
  <title>Live Private Gitea Telemetry — gitea.shadowrend.com</title>
  <defs>
    <linearGradient id="t-border" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#38e8ff"/>
      <stop offset="48%" stop-color="#34f5c5"/>
      <stop offset="100%" stop-color="#a855f7"/>
    </linearGradient>
    <linearGradient id="t-bignum" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#ffffff"/>
      <stop offset="52%" stop-color="#38e8ff"/>
      <stop offset="100%" stop-color="#34f5c5"/>
    </linearGradient>
    <linearGradient id="t-cava-grad" x1="0%" y1="0%" x2="0%" y2="100%">
      <stop offset="0%" stop-color="#72ffdf"/>
      <stop offset="48%" stop-color="#38e8ff"/>
      <stop offset="100%" stop-color="#a855f7"/>
    </linearGradient>
    <linearGradient id="t-scan" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#38e8ff" stop-opacity="0"/>
      <stop offset="50%" stop-color="#38e8ff" stop-opacity="0.06"/>
      <stop offset="100%" stop-color="#34f5c5" stop-opacity="0"/>
    </linearGradient>
    <radialGradient id="t-glow-1" cx="15%" cy="15%" r="45%">
      <stop offset="0%" stop-color="#38e8ff" stop-opacity="0.11"/>
      <stop offset="100%" stop-color="#060913" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="t-glow-2" cx="88%" cy="85%" r="48%">
      <stop offset="0%" stop-color="#a855f7" stop-opacity="0.12"/>
      <stop offset="100%" stop-color="#060913" stop-opacity="0"/>
    </radialGradient>
    <clipPath id="t-clip">
      <rect x="2" y="2" width="916" height="630" rx="16"/>
    </clipPath>
    <clipPath id="t-lang-clip">
      <rect x="38" y="522" width="844" height="12" rx="6"/>
    </clipPath>
    <filter id="t-mint-glow" x="-60%" y="-60%" width="220%" height="220%">
      <feGaussianBlur stdDeviation="2.2" result="b"/>
      <feMerge>
        <feMergeNode in="b"/>
        <feMergeNode in="SourceGraphic"/>
      </feMerge>
    </filter>
    <filter id="t-cell-glow" x="-40%" y="-40%" width="180%" height="180%">
      <feGaussianBlur stdDeviation="1.3" result="b"/>
      <feMerge>
        <feMergeNode in="b"/>
        <feMergeNode in="SourceGraphic"/>
      </feMerge>
    </filter>
  </defs>

  <style>
    .t-live-dot {{
      transform-box: fill-box;
      transform-origin: center;
      animation: tPulse 2.4s ease-in-out infinite;
    }}
    .t-border-glow {{
      animation: tBreath 5.2s ease-in-out infinite;
    }}
    .t-scan {{
      animation: tScan 9s linear infinite;
    }}
    .cava-bar {{
      transform-box: fill-box;
      transform-origin: bottom;
      animation: cavaWave 3.2s ease-in-out infinite;
    }}
    .hm-lv5 {{
      animation: hmGlow 3.6s ease-in-out infinite;
    }}
    .hm-lv4 {{
      animation: hmGlow 4.4s ease-in-out infinite;
    }}
    .lang-bar-wrap {{
      transform-box: fill-box;
      transform-origin: left center;
      animation: barReveal 1.2s cubic-bezier(0.22, 1, 0.36, 1) forwards;
    }}
    @keyframes tPulse {{
      0%, 100% {{ opacity: 1; transform: scale(1); }}
      50% {{ opacity: 0.5; transform: scale(0.84); }}
    }}
    @keyframes tBreath {{
      0%, 100% {{ opacity: 0.30; }}
      50% {{ opacity: 0.72; }}
    }}
    @keyframes tScan {{
      0% {{ transform: translateX(-260px); }}
      100% {{ transform: translateX(1040px); }}
    }}
    @keyframes cavaWave {{
      0%, 100% {{ transform: scaleY(0.92); opacity: 0.88; }}
      50% {{ transform: scaleY(1.05); opacity: 1; }}
    }}
    @keyframes hmGlow {{
      0%, 100% {{ opacity: 0.90; }}
      50% {{ opacity: 1; }}
    }}
    @keyframes barReveal {{
      from {{ transform: scaleX(0.06); opacity: 0.4; }}
      to {{ transform: scaleX(1); opacity: 1; }}
    }}
    @media (prefers-reduced-motion: reduce) {{
      .t-live-dot, .t-border-glow, .t-scan, .cava-bar, .hm-lv5, .hm-lv4, .lang-bar-wrap {{
        animation: none !important;
      }}
    }}
  </style>

  <!-- Base glass surface -->
  <g clip-path="url(#t-clip)">
    <rect x="2" y="2" width="916" height="630" fill="#060913"/>
    <rect x="2" y="2" width="916" height="630" fill="url(#t-glow-1)"/>
    <rect x="2" y="2" width="916" height="630" fill="url(#t-glow-2)"/>
    <rect class="t-scan" x="0" y="38" width="220" height="594" fill="url(#t-scan)"/>
    <!-- Titlebar -->
    <rect x="2" y="2" width="916" height="36" fill="#ffffff" fill-opacity="0.036"/>
    <line x1="2" y1="38" x2="918" y2="38" stroke="#8cd2ff" stroke-opacity="0.15" stroke-width="1"/>
  </g>

  <!-- Outer border -->
  <rect class="t-border-glow" x="2" y="2" width="916" height="630" rx="16" fill="none" stroke="url(#t-border)" stroke-width="3.2" opacity="0.4"/>
  <rect x="2" y="2" width="916" height="630" rx="16" fill="none" stroke="url(#t-border)" stroke-width="1.5"/>

  <!-- Window chrome -->
  <circle cx="24" cy="20" r="4" fill="#ff5f7e"/>
  <circle cx="38" cy="20" r="4" fill="#ffd166"/>
  <circle cx="52" cy="20" r="4" fill="#34f5c5"/>
  <text x="68" y="24" font-family="{FONT_MONO}" font-size="11" font-weight="600" fill="#d3e8ff">gitea.shadowrend.com — live private forge telemetry</text>

  <!-- Titlebar right badges -->
  <rect x="748" y="10" width="46" height="20" rx="10" fill="#0e2238" stroke="#38e8ff" stroke-opacity="0.42" stroke-width="1"/>
  <text x="771" y="23.5" text-anchor="middle" font-family="{FONT_MONO}" font-size="9.5" font-weight="700" fill="#e8fcff">26w</text>

  <rect x="802" y="10" width="98" height="20" rx="10" fill="#34f5c5" fill-opacity="0.12" stroke="#34f5c5" stroke-opacity="0.48" stroke-width="1"/>
  <circle class="t-live-dot" cx="816" cy="20" r="3.2" fill="#34f5c5" filter="url(#t-mint-glow)"/>
  <text x="826" y="23.5" font-family="{FONT_MONO}" font-size="9.2" font-weight="700" fill="#6dfce0" letter-spacing="0.5">LIVE DATA</text>

  <!-- Hero metric header -->
  <text x="24" y="75" font-family="{FONT_SANS}" font-size="22" font-weight="700" fill="#f4f9ff" letter-spacing="-0.3">Private Forge Activity Overview</text>
  <text x="24" y="96" font-family="{FONT_MONO}" font-size="10.4" fill="#8fb8e2">Every account &amp; private repo · canonical aggregate counts only (zero repo names)</text>

  <text x="896" y="81" text-anchor="end" font-family="{FONT_SANS}" font-size="34" font-weight="700" fill="url(#t-bignum)" letter-spacing="-0.5">{xml_esc(fmt_int(m["contributions_12m"]))}</text>
  <text x="896" y="99" text-anchor="end" font-family="{FONT_MONO}" font-size="10" fill="#8fb8e2">canonical events · since {xml_esc(hm["first_event_date"][:7])}</text>

  <!-- Left Panel: 26-Week Contribution Heatmap -->
  <rect x="22" y="116" width="536" height="178" rx="11" fill="#050a18" stroke="#6ed2ff" stroke-opacity="0.22" stroke-width="1"/>
  {''.join(month_svgs)}
  <g font-family="{FONT_MONO}" font-size="9" fill="#7da4cc">
    <text x="34" y="173">Mon</text>
    <text x="34" y="209">Wed</text>
    <text x="34" y="245">Fri</text>
  </g>
  {''.join(cell_svgs)}
  <text x="66" y="283.5" font-family="{FONT_MONO}" font-size="9.2" fill="#739ac2">canonical events · no repo names exposed</text>
  <text x="404" y="283.5" font-family="{FONT_MONO}" font-size="9" fill="#739ac2">Less</text>
  {''.join(legend_svgs)}
  <text x="514" y="283.5" font-family="{FONT_MONO}" font-size="9" fill="#739ac2">More</text>

  <!-- Right Panel: cava - swarm pulse -->
  <rect x="572" y="116" width="326" height="178" rx="11" fill="#050a18" stroke="#6ed2ff" stroke-opacity="0.22" stroke-width="1"/>
  <text x="588" y="137" font-family="{FONT_MONO}" font-size="10.2" font-weight="700" fill="#cde4ff">cava — swarm pulse</text>
  <text x="882" y="137" text-anchor="end" font-family="{FONT_MONO}" font-size="9.5" font-weight="600" fill="#34f5c5">26w spectrum</text>
  <line x1="588" y1="145" x2="882" y2="145" stroke="#82c8ff" stroke-opacity="0.10" stroke-width="1"/>
  {''.join(cava_svgs)}
  <line x1="588" y1="238" x2="882" y2="238" stroke="#82c8ff" stroke-opacity="0.14" stroke-width="1"/>

  <g font-family="{FONT_SANS}">
    <text x="588" y="263" font-size="17" font-weight="700" fill="#eef7ff">{xml_esc(fmt_int(hm["events_30d"]))}</text>
    <text x="588" y="279" font-family="{FONT_MONO}" font-size="9.2" fill="#7fa6ce">events · 30d</text>

    <text x="698" y="263" font-size="17" font-weight="700" fill="#72ffdf">{xml_esc(fmt_int(hm["peak_day_events"]))}</text>
    <text x="698" y="279" font-family="{FONT_MONO}" font-size="9.2" fill="#7fa6ce">peak · 1 day</text>

    <text x="808" y="263" font-size="17" font-weight="700" fill="#38e8ff">{xml_esc(fmt_int(hm["active_days"]))}d</text>
    <text x="808" y="279" font-family="{FONT_MONO}" font-size="9.2" fill="#7fa6ce">active days</text>
  </g>

  <!-- KPI Cards Grid (2x4) -->
  {''.join(kpi_svgs)}

  <!-- Language Distribution Card -->
  <rect x="22" y="486" width="876" height="128" rx="11" fill="#050a18" stroke="#6ed2ff" stroke-opacity="0.22" stroke-width="1"/>
  <text x="38" y="508" font-family="{FONT_MONO}" font-size="10.4" font-weight="700" fill="#cde4ff">primary language distribution · {xml_esc(fmt_int(m["repos_total"]))} private repositories</text>
  <text x="882" y="508" text-anchor="end" font-family="{FONT_MONO}" font-size="10" font-weight="600" fill="#72ffdf">total forge size: {size_gb:.2f} GB · aggregate counts only</text>

  <!-- Stacked progress bar -->
  <rect x="38" y="522" width="844" height="12" rx="6" fill="#0f1b33"/>
  <g clip-path="url(#t-lang-clip)">
    <g class="lang-bar-wrap">
      {''.join(seg_svgs)}
    </g>
  </g>

  <!-- Language chips -->
  {''.join(chip_svgs)}
</svg>
'''


def render_systems_svg(snap: dict[str, Any]) -> str:
    m = snap["metrics"]
    repos_str = fmt_int(m["repos_total"])
    events_str = fmt_int(m["all_time_events"])

    cards = [
        {
            "title": "Live Private Forge Telemetry",
            "badge": "LIVE TELEMETRY",
            "badge_w": 106,
            "accent": "#34f5c5",
            "sub": "gitea.shadowrend.com ↗",
            "line1": f"Patched Gitea v28.4.0 streaming {events_str} live aggregate events",
            "line2": f"across {repos_str} private repos — zero repo names exposed.",
            "tags": "Gitea Patch · Nomad · Vault PKI · Canonical Counts",
        },
        {
            "title": "Portfolio, Dossiers & Post-Mortems",
            "badge": "PORTFOLIO & OPS",
            "badge_w": 112,
            "accent": "#38e8ff",
            "sub": "codalume.com ↗",
            "line1": "Verified operating record: 2,000+ architectural decisions,",
            "line2": "44 RFCs, adversary threat models & incident post-mortems.",
            "tags": "Systems Architecture · 10–15 Node HA · RFCs",
        },
        {
            "title": "Waidrn — Patronage Inverted",
            "badge": "LIVE PRODUCT · v5.4",
            "badge_w": 124,
            "accent": "#34f5c5",
            "sub": "waidrn.com ↗",
            "line1": "Live public crowdfunding & wish-delivery platform built in",
            "line2": "server-rendered Rust + PostgreSQL with blue/green Nomad.",
            "tags": "Rust · PostgreSQL · Nomad Blue/Green · Strict CSP",
        },
        {
            "title": "IJNT 2026 Published Paper",
            "badge": "OWN WORK · NO AI",
            "badge_w": 116,
            "accent": "#c084fc",
            "sub": "doi.org/10.1142/S1793042126500909 ↗",
            "line1": "T. Jędrzejak, M. Mionskowski — Polynomial Pell equations",
            "line2": "with D(x) = x⁶ + ax² + b. Completed without AI.",
            "tags": "Int. J. Number Theory · May 2026 · Math PhD",
        },
        {
            "title": "CodeWhale OSS Contributions",
            "badge": "OSS · MERGED PRS",
            "badge_w": 116,
            "accent": "#38e8ff",
            "sub": "codewhale-hq/Codewhale · PR #4928 & #5591 ↗",
            "line1": "2 merged upstream PRs (TUI expansion & goal cadence),",
            "line2": "12 issues filed & supervised-operation lifecycle architecture.",
            "tags": "PR #4928 · PR #5591 · Agent Harness Supervision",
        },
        {
            "title": "QuantaBull · OOS Risk Harness",
            "badge": "QUANT RESEARCH",
            "badge_w": 106,
            "accent": "#ffd166",
            "sub": "QuantaBull FZCO (03–07.2026) · Risk Evaluator",
            "line1": "Quantitative math contract + pre-registered OOS evaluator:",
            "line2": "121.9M deflation trials, 1x–3x costs, SHA-256 kill-gates.",
            "tags": "Rust · Python · Holdout Discipline · Audited",
        },
    ]

    card_svgs: list[str] = []
    for idx, c in enumerate(cards):
        col = idx % 2
        row = idx // 2
        cx = 22 + col * 444
        cy = 52 + row * 132
        cw = 432
        ch = 120
        accent = c["accent"]
        bw = c["badge_w"]
        bx = cx + cw - bw - 14

        card_svgs.append(
            f'<rect x="{cx}" y="{cy}" width="{cw}" height="{ch}" rx="11" '
            f'fill="#081022" stroke="#6ed2ff" stroke-opacity="0.22" stroke-width="1"/>'
            f'<rect x="{cx + 14}" y="{cy + 0.5}" width="54" height="2.2" rx="1" fill="{accent}" opacity="0.9"/>'
            f'<text x="{cx + 16}" y="{cy + 27}" font-family="{FONT_SANS}" font-size="14" '
            f'font-weight="700" fill="#f4f9ff">{xml_esc(c["title"])}</text>'
            f'<rect x="{bx}" y="{cy + 12}" width="{bw}" height="19" rx="9.5" '
            f'fill="{accent}" fill-opacity="0.12" stroke="{accent}" stroke-opacity="0.46" stroke-width="0.9"/>'
            f'<text x="{bx + bw / 2:.1f}" y="{cy + 24.8}" text-anchor="middle" '
            f'font-family="{FONT_MONO}" font-size="8.6" font-weight="700" fill="{accent}" '
            f'letter-spacing="0.3">{xml_esc(c["badge"])}</text>'
            f'<text x="{cx + 16}" y="{cy + 46}" font-family="{FONT_MONO}" font-size="10.4" '
            f'font-weight="600" fill="{accent}">{xml_esc(c["sub"])}</text>'
            f'<text x="{cx + 16}" y="{cy + 68}" font-family="{FONT_SANS}" font-size="11.2" '
            f'fill="#bfd9f4">{xml_esc(c["line1"])}</text>'
            f'<text x="{cx + 16}" y="{cy + 85}" font-family="{FONT_SANS}" font-size="11.2" '
            f'fill="#bfd9f4">{xml_esc(c["line2"])}</text>'
            f'<line x1="{cx + 16}" y1="{cy + 96}" x2="{cx + cw - 16}" y2="{cy + 96}" '
            f'stroke="#82c8ff" stroke-opacity="0.12" stroke-width="1"/>'
            f'<text x="{cx + 16}" y="{cy + 111}" font-family="{FONT_MONO}" font-size="9.2" '
            f'fill="#7fa6ce">{xml_esc(c["tags"])}</text>'
        )

    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 920 456" width="920" height="456" role="img" aria-label="Verified Public Systems and Proof Points">
  <title>Verified Public Proof Points — Maciej Mionskowski</title>
  <defs>
    <linearGradient id="s-border" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#38e8ff"/>
      <stop offset="48%" stop-color="#34f5c5"/>
      <stop offset="100%" stop-color="#a855f7"/>
    </linearGradient>
    <radialGradient id="s-glow-1" cx="14%" cy="85%" r="44%">
      <stop offset="0%" stop-color="#34f5c5" stop-opacity="0.10"/>
      <stop offset="100%" stop-color="#060913" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="s-glow-2" cx="88%" cy="18%" r="45%">
      <stop offset="0%" stop-color="#a855f7" stop-opacity="0.12"/>
      <stop offset="100%" stop-color="#060913" stop-opacity="0"/>
    </radialGradient>
    <clipPath id="s-clip">
      <rect x="2" y="2" width="916" height="452" rx="16"/>
    </clipPath>
  </defs>
  <style>
    .s-border-glow {{
      animation: sBreath 5.6s ease-in-out infinite;
    }}
    @keyframes sBreath {{
      0%, 100% {{ opacity: 0.28; }}
      50% {{ opacity: 0.68; }}
    }}
    @media (prefers-reduced-motion: reduce) {{
      .s-border-glow {{ animation: none !important; }}
    }}
  </style>

  <g clip-path="url(#s-clip)">
    <rect x="2" y="2" width="916" height="452" fill="#060913"/>
    <rect x="2" y="2" width="916" height="452" fill="url(#s-glow-1)"/>
    <rect x="2" y="2" width="916" height="452" fill="url(#s-glow-2)"/>
    <rect x="2" y="2" width="916" height="36" fill="#ffffff" fill-opacity="0.036"/>
    <line x1="2" y1="38" x2="918" y2="38" stroke="#8cd2ff" stroke-opacity="0.15" stroke-width="1"/>
  </g>

  <rect class="s-border-glow" x="2" y="2" width="916" height="452" rx="16" fill="none" stroke="url(#s-border)" stroke-width="3" opacity="0.38"/>
  <rect x="2" y="2" width="916" height="452" rx="16" fill="none" stroke="url(#s-border)" stroke-width="1.5"/>

  <circle cx="24" cy="20" r="4" fill="#ff5f7e"/>
  <circle cx="38" cy="20" r="4" fill="#ffd166"/>
  <circle cx="52" cy="20" r="4" fill="#34f5c5"/>
  <text x="68" y="24" font-family="{FONT_MONO}" font-size="11" font-weight="600" fill="#d3e8ff">verified public proof points — inspectable systems</text>
  <text x="896" y="24" text-anchor="end" font-family="{FONT_MONO}" font-size="9.5" font-weight="600" fill="#72ffdf">PUBLIC LINKS BELOW · ZERO PRIVATE CODE</text>

  {''.join(card_svgs)}
</svg>
'''


def render_readme_md(snap: dict[str, Any]) -> str:
    """Render README.md with rich SVG alt attributes + plain-text Verified Specs & Telemetry."""
    m = snap["metrics"]
    hm = snap["heatmap"]
    size_gb = float(snap["total_size_gb"])
    languages: dict[str, int] = snap["languages"]

    events_str = fmt_int(m["all_time_events"])
    repos_str = fmt_int(m["repos_total"])
    repos_priv_str = fmt_int(m["repos_private"])
    repos_arch_str = fmt_int(m["repos_archived"])
    prs_str = fmt_int(m["prs_total"])
    prs_merged_str = fmt_int(m["prs_merged"])
    prs_pct = int(round((m["prs_merged"] / m["prs_total"]) * 100)) if m["prs_total"] else 0
    pushes_str = fmt_int(m["pushes_total"])
    contrib_str = fmt_int(m["contributors_total"])
    comments_str = fmt_int(m["comments_total"])
    comments_pr_str = fmt_int(m["comments_pr"])
    comments_issue_str = fmt_int(m["comments_issue"])
    issues_str = fmt_int(m["issues_total"])
    issues_closed_str = fmt_int(m["issues_closed"])
    issues_pct = int(round((m["issues_closed"] / m["issues_total"]) * 100)) if m["issues_total"] else 0
    tags_str = fmt_int(m["tags_total"])
    events_30d_str = fmt_int(hm["events_30d"])
    peak_day_str = fmt_int(hm["peak_day_events"])
    active_days_str = fmt_int(hm["active_days"])
    latest_date = hm["latest_event_date"]
    first_ym = hm["first_event_date"][:7]

    lang_total = sum(languages.values()) or 1
    lang_summary_alt = ", ".join(
        f"{lang} {cnt} ({(cnt / lang_total) * 100:.1f}%)"
        for lang, cnt in list(languages.items())[:6]
    )
    lang_summary_md = " · ".join(
        f"**{lang}** {cnt} ({(cnt / lang_total) * 100:.1f}%)"
        for lang, cnt in list(languages.items())[:6]
    )

    hero_alt = (
        f"Maciej Mionskowski — AI Systems Operator, Agent Harness &amp; Distributed Infrastructure Architect, "
        f"Math PhD Candidate (Szczecin, Poland · 100% Remote PL/EU/Global, Any Timezone) · "
        f"{events_str} live private forge events across {repos_str} repos ({size_gb:.2f} GB) · "
        f"150B+ tokens orchestrated · 10-15 server Nomad/Consul/Vault/Patroni HA cluster · gitea.shadowrend.com"
    )
    cta_alt = (
        f"Open Full Interactive Live Telemetry -&gt; gitea.shadowrend.com — "
        f"{events_str} canonical events, {repos_str} private repos ({size_gb:.2f} GB), "
        f"{prs_str} PRs ({prs_merged_str} merged), {pushes_str} pushes, live 26-week heatmap"
    )
    telemetry_alt = (
        f"Live Private Gitea Telemetry (gitea.shadowrend.com, latest event {latest_date}): "
        f"{events_str} canonical events, {repos_str} private repos ({size_gb:.2f} GB), "
        f"{prs_str} PRs ({prs_merged_str} merged), {pushes_str} git pushes, {comments_str} review comments, "
        f"{issues_str} issues ({issues_closed_str} closed), {tags_str} tags, {contrib_str} human/agent contributors, "
        f"{events_30d_str} events/30d, peak {peak_day_str}/day; languages: {lang_summary_alt}; "
        f"150B+ tokens orchestrated (up to 80 parallel agents); 10-15 server Nomad/Consul/Vault/Patroni HA cluster"
    )
    systems_alt = (
        f"Verified Public Proof Points: gitea.shadowrend.com Live Private Forge Telemetry ({events_str} events, {repos_str} repos), "
        f"codalume.com Portfolio &amp; Incident Post-Mortems, waidrn.com Live Rust+PostgreSQL Product v5.4, "
        f"IJNT 2026 Peer-Reviewed Paper DOI 10.1142/S1793042126500909 (completed without AI), "
        f"CodeWhale OSS Merged PRs #4928 &amp; #5591, QuantaBull FZCO Quantitative Research Contract &amp; OOS Risk Harness"
    )

    return f'''<div align="center">

<a href="https://gitea.shadowrend.com" title="Open Live Private Forge Telemetry on gitea.shadowrend.com">
  <img src="./assets/hero.svg" alt="{hero_alt}" width="100%" />
</a>

<br/>

<a href="https://gitea.shadowrend.com" title="Open Full Interactive Live Telemetry -> gitea.shadowrend.com">
  <img src="./assets/cta.svg" alt="{cta_alt}" width="100%" />
</a>

<br/>

<a href="https://gitea.shadowrend.com" title="Inspect Live Private Gitea Telemetry & Contribution Heatmap">
  <img src="./assets/telemetry.svg" alt="{telemetry_alt}" width="100%" />
</a>

<br/>

<a href="https://codalume.com" title="Explore Architecture Dossiers, Live Systems & Published Post-Mortems on codalume.com">
  <img src="./assets/systems.svg" alt="{systems_alt}" width="100%" />
</a>

</div>

---

## Verified Specs & Telemetry

> **Maciej Mionskowski** — AI Systems Operator · Agent Harness & Distributed Infrastructure Architect · Math PhD Candidate (University of Szczecin)  
> **Location & Availability:** Szczecin, Poland · **100% Remote (PL / EU / Global · Any Timezone)**  
> **Live Interactive Dashboard:** [gitea.shadowrend.com](https://gitea.shadowrend.com) · **Portfolio & Post-Mortems:** [codalume.com](https://codalume.com) · **Live Product:** [waidrn.com](https://waidrn.com)

| Metric | Live Aggregate Value | Breakdown / Scope |
| :--- | :--- | :--- |
| **Canonical Forge Events** | **`{events_str}`** | Since `{first_ym}` · latest event `{latest_date}` · `{events_30d_str}` in last 30d · peak `{peak_day_str}`/day (`{active_days_str}` active days) |
| **Private Repositories & Size** | **`{repos_str}` repos · `{size_gb:.2f} GB`** | `{repos_priv_str}` private (`{repos_arch_str}` archived) · zero private repo names or source code exposed |
| **Pull Requests & Reviews** | **`{prs_str}` PRs · `{comments_str}` comments** | `{prs_merged_str}` merged (`{prs_pct}%`) · `{comments_pr_str}` PR + `{comments_issue_str}` issue comments · AI review council & CI gated |
| **Git Pushes, Issues & Tags** | **`{pushes_str}` pushes · `{issues_str}` issues · `{tags_str}` tags** | All branches · `{contrib_str}` human/agent contributors · `{issues_closed_str}` issues closed (`{issues_pct}%`) |
| **Primary Language Mix** | {lang_summary_md} | Aggregate repository primary-language counts across `{repos_str}` private repositories |
| **AI Fleet & Harness Scale** | **`150B+` tokens orchestrated** | Fleets of up to `80` parallel agents across `6` projects · deterministic compiler/test-oracle CI gates & supervision protocols |
| **Production HA Infrastructure** | **`10–15` bare-metal & VPS servers** | HashiCorp **Nomad**, **Consul**, **Vault HA** (3-voter Raft quorum, PKI/mTLS), **6 Patroni PostgreSQL** HA clusters, Traefik, WireGuard/NetBird, Borg encrypted backups, Prometheus/Grafana |

### Verified Public Proof Points

- **Live Private Forge Telemetry ([gitea.shadowrend.com](https://gitea.shadowrend.com)):** Patched Gitea v28.4.0 streaming canonical aggregate event counts and a 26-week contribution heatmap across `{repos_str}` private repositories (`{size_gb:.2f} GB`) with zero private repository names exposed.
- **Portfolio, Dossiers & Incident Post-Mortems ([codalume.com](https://codalume.com)):** Documented operating record spanning 2,000+ numbered architectural decisions with explicit rejected alternatives, 44 RFCs, threat models, and published incident post-mortems.
- **Live Public Product ([waidrn.com](https://waidrn.com)):** *Waidrn* (v5.4) — live public wish-pooling and patronage platform built in server-rendered **Rust + PostgreSQL**, deployed via blue/green Nomad jobs with strict CSP/CSRF security posture.
- **Peer-Reviewed Mathematics — Completed Without AI ([DOI `10.1142/S1793042126500909`](https://doi.org/10.1142/S1793042126500909)):** T. Jędrzejak, M. Mionskowski, *"Polynomial Pell equations with D(x) = x⁶ + ax² + b"*, *International Journal of Number Theory* (2026) — independent mathematical research completed entirely without AI assistance; Math PhD Candidate at the University of Szczecin (M.Sc. with distinction, GPA 4.992/5).
- **Quantitative Research & OOS Risk Harness:** Quantitative Mathematics Researcher contract at **QuantaBull FZCO** (03.2026–07.2026, Dubai / remote) auditing mathematical execution/pricing frameworks, plus an audited out-of-sample risk evaluation harness (121.9M multiple-testing deflation trials, multi-era holdout qualification across 1x/2x/3x transaction costs, drop-not-tune kill-gates with SHA-256 append-only audit register).
- **Open-Source Contributions (CodeWhale & Arch Linux):** Upstream contributor to the **CodeWhale** AI agent harness with 2 merged PRs ([`#4928`](https://github.com/codewhale-hq/Codewhale/pull/4928) TUI thinking-expansion setting, [`#5591`](https://github.com/codewhale-hq/Codewhale/pull/5591) goal-continuation cadence fix), 12 upstream issues filed, and the proposed supervised-operation lifecycle stack (lifecycle outbox, `/relaunch`, control socket); author of the `hyprland-screenshot` Arch Linux AUR package.
- **Hands-On Stack:** `Rust` · `Python` · `C/C++` · `SQL (PostgreSQL)` · `Bash / Arch Linux` · `Docker` · `HashiCorp Nomad / Consul / Vault HA` · `Patroni` · `Redis` · `Traefik` · `Terraform` · `Ansible` · `Prometheus & Grafana` · `WireGuard / NetBird` · `MCP & Deterministic CI Oracles`.

<div align="center">

**Direct Links:**
[Live Telemetry (`gitea.shadowrend.com`)](https://gitea.shadowrend.com) ·
[Portfolio (`codalume.com`)](https://codalume.com) ·
[Live Product (`waidrn.com`)](https://waidrn.com) ·
[IJNT 2026 Paper (`DOI`)](https://doi.org/10.1142/S1793042126500909) ·
[CodeWhale PR `#4928`](https://github.com/codewhale-hq/Codewhale/pull/4928) ·
[CodeWhale PR `#5591`](https://github.com/codewhale-hq/Codewhale/pull/5591) ·
[LinkedIn](https://linkedin.com/in/maciej-mionskowski)

<sub>
Auto-synced daily from <a href="https://gitea.shadowrend.com">gitea.shadowrend.com</a> (aggregates only — zero private repository names, commit messages, or source code exposed). The IJNT 2026 publication is independent mathematical research completed without AI.
</sub>

</div>
'''


def canonical_fingerprint(snap: dict[str, Any]) -> str:
    """Stable hashable representation of all live numbers/heatmap so idle days cause zero diff."""
    core = {
        "metrics": snap["metrics"],
        "total_size_gb": snap["total_size_gb"],
        "languages": snap["languages"],
        "heatmap_daily": snap["heatmap"]["daily"],
        "latest_event_date": snap["heatmap"]["latest_event_date"],
    }
    return json.dumps(core, sort_keys=True, separators=(",", ":"))


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Generate animated GitHub profile SVGs from live Gitea telemetry.")
    parser.add_argument("--out-dir", type=Path, default=repo_root / "assets", help="Output SVG directory")
    parser.add_argument("--snapshot", type=Path, default=repo_root / "data" / "telemetry_snapshot.json", help="Aggregate snapshot path")
    parser.add_argument("--vault-path", default=DEFAULT_VAULT_GITEA_PATH, help="Vault KV v2 path for Gitea token")
    parser.add_argument("--public-only", action="store_true", help="Skip authenticated Gitea API size/language lookup")
    parser.add_argument("--force", action="store_true", help="Regenerate SVGs even if aggregate numbers have not changed")
    args = parser.parse_args(argv)

    prev_snap: dict[str, Any] | None = None
    if args.snapshot.is_file():
        try:
            prev_snap = json.loads(args.snapshot.read_text(encoding="utf-8"))
        except Exception:
            prev_snap = None

    # 1. Public live overview HTML
    overview_html = http_get_text(GITEA_BASE_URL + "/")
    metrics = parse_public_overview(overview_html)

    # 2. Public live heatmap JSON
    heatmap = fetch_heatmap_daily()

    # 3. Optional authenticated aggregate size (GB) & language counts (strictly aggregates!)
    size_gb: float | None = None
    languages: dict[str, int] | None = None
    private_repo_names: list[str] = []

    if not args.public_only:
        token = resolve_gitea_token(args.vault_path)
        if token:
            size_gb, languages, private_repo_names = fetch_gitea_api_aggregates(token)

    if size_gb is None:
        size_gb = float((prev_snap or {}).get("total_size_gb", 6.17))
    if not languages:
        languages = dict(
            (prev_snap or {}).get(
                "languages",
                {"Rust": 75, "Markdown": 70, "Shell": 12, "HCL": 5, "Python": 5, "Other": 19},
            )
        )

    snap: dict[str, Any] = {
        "schema_version": 1,
        "source": GITEA_BASE_URL,
        "metrics": metrics,
        "total_size_gb": round(float(size_gb), 2),
        "languages": languages,
        "heatmap": heatmap,
    }

    # Skip regeneration if nothing changed and all SVGs + README exist
    readme_path = repo_root / "README.md"
    svgs_exist = all(
        (args.out_dir / name).is_file()
        for name in ("hero.svg", "cta.svg", "telemetry.svg", "systems.svg")
    ) and readme_path.is_file()
    if (
        not args.force
        and prev_snap is not None
        and svgs_exist
        and canonical_fingerprint(prev_snap) == canonical_fingerprint(snap)
    ):
        print(
            f"No metric changes detected ({fmt_int(metrics['all_time_events'])} events, "
            f"{fmt_int(metrics['repos_total'])} repos, {size_gb:.2f} GB) — skipping regeneration."
        )
        return 0

    rendered = {
        "hero.svg": render_hero_svg(snap),
        "cta.svg": render_cta_svg(snap),
        "telemetry.svg": render_telemetry_svg(snap),
        "systems.svg": render_systems_svg(snap),
    }
    readme_md = render_readme_md(snap)
    snap_json = json.dumps(snap, indent=2, sort_keys=True) + "\n"

    # Fail-closed privacy & policy guard BEFORE touching disk
    guard_payload = dict(rendered)
    guard_payload["telemetry_snapshot.json"] = snap_json
    guard_payload["README.md"] = readme_md
    assert_no_exposure(guard_payload, private_repo_names)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    args.snapshot.parent.mkdir(parents=True, exist_ok=True)

    for filename, svg_content in rendered.items():
        (args.out_dir / filename).write_text(svg_content, encoding="utf-8")
    readme_path.write_text(readme_md, encoding="utf-8")
    args.snapshot.write_text(snap_json, encoding="utf-8")

    print(
        f"Generated 4 SVGs + README.md + aggregate snapshot ({fmt_int(metrics['all_time_events'])} events, "
        f"{fmt_int(metrics['repos_total'])} repos, {size_gb:.2f} GB, "
        f"privacy guard checked {len(private_repo_names)} private repo names)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
