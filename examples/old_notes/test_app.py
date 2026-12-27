import pytest
import app

DATA = b"the plan is in the blue folder"

def test_round_trip(tmp_path):
    app.save(tmp_path, DATA)
    assert app.read(tmp_path) == DATA
