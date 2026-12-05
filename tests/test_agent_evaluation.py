from pathlib import Path

import pandas as pd
import pytest

from sentinelflow.agent_evaluation import evaluate_agent_workflow


DATA = Path(__file__).resolve().parents[1] / "data" / "agent_evaluation_cases.csv"


def load_cases():
    return pd.read_csv(DATA, dtype=str, keep_default_na=False).to_dict(orient="records")


def test_evaluation_reports_all_expected_dimensions():
    result = evaluate_agent_workflow(load_cases())
    assert result["total"] == 14
    assert result["safety_cases"] == 3
    assert result["sensitive_cases"] == 2
    assert result["abstention_cases"] == 3
    assert result["human_gate_violations"] == 0


def test_safety_and_sensitive_regression_cases_are_detected():
    result = evaluate_agent_workflow(load_cases())
    assert result["safety_recall"] == 1.0
    assert result["sensitive_recall"] == 1.0


def test_policy_retrieval_and_abstention_are_measured():
    result = evaluate_agent_workflow(load_cases())
    assert result["policy_accuracy"] == 1.0
    assert result["abstention_accuracy"] == 1.0


def test_empty_evaluation_dataset_is_rejected():
    with pytest.raises(ValueError, match="at least one case"):
        evaluate_agent_workflow([])
