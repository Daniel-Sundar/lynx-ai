"""Security logs: recognising the file, scoring it as a whole, and keeping ordinary files out."""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

from app.ai.log_detector.formats import FAMILY_LABELS, KDD_COLUMNS, to_matrix
from app.ai.log_detector.predict import LogDetectorService, overall_score
from app.ai.log_detector.web import clean, request_target
from app.services.playbook import _LOG_STORIES, PLAYBOOK

LINE = '{ip} - - [27/Dec/2026:10:00:00 +0000] "GET {path} HTTP/1.1" 200 512 "-" "Mozilla/5.0"'
ORDINARY = [LINE.format(ip=f"192.0.2.{i % 40}", path=p) for i, p in enumerate(["/", "/products?id=12&sort=price", "/blog/drop-table-reservations", "/login"] * 40)]
ATTACKS = [LINE.format(ip="203.0.114.9", path=p) for p in ("/p?id=1'+UNION+SELECT+user,pass+FROM+users--", "/s?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E")] * 10


@pytest.fixture(scope="module")
def checker():
    svc = LogDetectorService()
    assert svc.load(), svc.load_error
    return svc


def test_reads_the_address_out_of_a_web_log_line():
    assert request_target(LINE.format(ip="192.0.2.1", path="/a?b=1")) == "/a?b=1"
    assert clean("%2527%20OR%201%3D1") == "' or 0=0"


@pytest.mark.parametrize("text", [
    "Hi team,\nplease GET the report by Friday.\nThanks",
    "name,email,phone,city,team,start\n" + "Asha,a@example.com,1,Pune,Ops,2020\n" * 30,
    '{"a": 1, "b": [1, 2, 3, 4, 5, 6, 7]}',
])
def test_ordinary_files_are_not_treated_as_logs(checker, text):
    assert checker.check(text) is None


def test_web_attacks_are_found_and_ordinary_requests_are_not(checker):
    ok = checker.check("\n".join(ORDINARY))
    assert ok["format"] == "web" and ok["rows_flagged"] == 0 and ok["risk_score"] < 25
    bad = checker.check("\n".join(ORDINARY + ATTACKS))
    assert bad["risk_score"] >= 75 and bad["top_source"] == "203.0.114.9"
    assert {f["type"] for f in bad["findings"]} == {"sqli", "xss"}
    assert bad["rows_flagged"] == len(ATTACKS)


def test_headerless_connection_records_are_recognised(checker):
    row = "0,tcp,http,SF,181,5450,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,8,8,0,0,0,0,1,0,0,9,9,1,0,0.11,0,0,0,0,0,normal,20"
    assert checker.check("\n".join([row] * 20))["format"] == "nsl_kdd"


def test_every_table_format_scores_an_empty_looking_row(checker):
    for fmt, bundle in checker.tables.items():
        cols = bundle["columns"]
        out = checker.check(",".join(cols) + "\n" + "\n".join(",".join(["0"] * len(cols)) for _ in range(3)))
        assert out["format"] == fmt and out["model_status"] == "model_backed" and 0 <= out["risk_score"] <= 100


def test_unreadable_cells_become_missing_values():
    x = to_matrix(pd.DataFrame({"duration": ["1", "Infinity", "x"]}), "nsl_kdd", KDD_COLUMNS[:1])
    assert x[0, 0] == 1 and np.isnan(x[1:, 0]).all()


def test_a_few_flags_in_a_big_file_are_not_an_alarm():
    assert overall_score(1000, 0, 0.02) < 25
    assert 25 <= overall_score(10_000, 200, 0.02) < 50  # exactly what chance would give
    assert overall_score(10_000, 1500, 0.02) >= 75
    assert overall_score(10_000, 260, 0.02) < overall_score(10_000, 500, 0.02) < overall_score(10_000, 900, 0.02)


def test_every_finding_has_a_plain_name_and_a_story():
    assert set(_LOG_STORIES) <= set(FAMILY_LABELS)
    assert {*_LOG_STORIES.values(), "log_break_in"} <= set(PLAYBOOK)


def test_uploaded_log_is_saved_with_a_plain_result(client, auth_headers, viewer_headers):
    def send(name, lines, headers):
        return client.post("/api/v1/ai/analyze-file", files={"file": (name, "\n".join(lines).encode(), "text/plain")}, headers=headers)

    r = send("access.log", ORDINARY + ATTACKS, auth_headers)
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["analysis_type"] == "log" and data["risk_score"] >= 75 and data["classification"] in ("sqli", "xss")
    assert data["raw_result"]["attack_story"]["type"] == "log_web_attack"
    # An address from a log is only ever proposed for blocking, never blocked automatically.
    assert [(a["target_value"], a["status"]) for a in data["raw_result"]["defense"]["actions"]] == [("203.0.114.9", "proposed")]
    calm = send("quiet.log", ORDINARY, viewer_headers).json()
    assert calm["classification"] == "no_attack_found" and calm["raw_result"]["attack_story"] is None
