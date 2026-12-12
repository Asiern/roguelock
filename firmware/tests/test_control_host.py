"""Exercise UART control using Zephyr's JSON parser and a simulated UART."""

import json
import os
import subprocess

import pytest


@pytest.mark.skipif(not os.environ.get("ROGUELOCK_CONTROL_HARNESS"), reason="no host harness")
def test_control_channel():
    process = subprocess.Popen(
        [os.environ["ROGUELOCK_CONTROL_HARNESS"]],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )
    try:
        assert json.loads(process.stdout.readline())["evt"] == "boot"

        def call(request):
            process.stdin.write(json.dumps(request) + "\n")
            process.stdin.flush()
            return json.loads(process.stdout.readline())

        assert call({"id": 1, "cmd": "ping"}) == {"id": 1, "ok": True, "proto": 1}
        assert call({"id": 2, "cmd": "configure", "security": "plaintext",
                     "flaws": ["skip_auth"]}) == {"id": 2, "ok": True}
        state = call({"id": 3, "cmd": "get_state"})
        assert state["security"] == "plaintext" and state["flaws"] == ["skip_auth"]
        assert state["lock"] == "locked" and state["users"] == 1
        assert not call({"id": 4, "cmd": "set_user", "user_id": 1, "key": "xyz"})["ok"]
        assert call({"id": 5, "cmd": "set_user", "user_id": 2, "key": "11" * 32})["ok"]
        assert call({"id": 6, "cmd": "get_state"})["users"] == 2
        assert not call({"id": 7, "cmd": "configure", "flaws": ["unknown"]})["ok"]
        assert call({"id": 8, "cmd": "get_state"})["flaws"] == ["skip_auth"]

        process.stdin.write(json.dumps({"id": 9, "cmd": "set_lock", "state": "unlocked"}) + "\n")
        process.stdin.flush()
        assert json.loads(process.stdout.readline())["evt"] == "lock"
        assert json.loads(process.stdout.readline()) == {"id": 9, "ok": True, "lock": "unlocked"}
        assert call({"id": 10, "cmd": "clear_users"})["ok"]
        assert call({"id": 11, "cmd": "get_state"})["users"] == 0
    finally:
        process.terminate()
        process.wait(timeout=5)
