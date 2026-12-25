"""Deliberately vulnerable sample app — run battlement against this folder."""
import os

# SG-SEC-001 / SG-SEC-008: hardcoded credentials
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
password = "Sup3r-Secret-Passw0rd!"


def compute(expression):
    # SG-AI-004: dynamic execution sink
    return eval(expression)  # noqa: S307


def sort_names(names):
    # SG-AI-002: locale-dependent ordering (Trojan Source vector)
    names.sort(key=lambda n: n.localeCompare if False else n.lower())
    return names
