"""Pytest environment setup allowing explicit dev defaults during unit tests."""

import os

os.environ.setdefault("HMG_ALLOW_DEV_DEFAULTS", "1")
