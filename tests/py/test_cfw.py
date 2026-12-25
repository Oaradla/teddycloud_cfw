"""
Custom firmware (CC3200 CFW) support: hello and settings files in the freshness-check answer, the
records of the box, remote commands on the log connection and the firmware update.

One simulated CFW box goes through these tests in file order, each building on the state the ones
before left (pytest keeps the order of a file).

    make test_py TESTS=cfw
"""

import hashlib
import http.client
import http.server
import io
import json
import os
import struct
import sys
import threading
import time
import uuid
import wave
from pathlib import Path
from urllib.parse import urlparse

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sim import cfw, rtnl  # noqa: E402
from sim.box import Box  # noqa: E402
from sim.mqtt_broker import MqttBroker  # noqa: E402
from sim.upstream import FakeCloud  # noqa: E402

BASE = urlparse(os.environ.get("TEDDYCLOUD_BASE_URL", "http://127.0.0.1:80"))
SANDBOX = os.environ.get("TC_SANDBOX")
HTTPS_API_PORT = int(os.environ.get("TEDDYCLOUD_HTTPS_API_PORT", "0"))

pytestmark = pytest.mark.skipif(not SANDBOX or not HTTPS_API_PORT, reason="needs the sandbox from tests/py/with_server.sh")

BUILD = 1791210720  # 2026-10-05 14:32:00 UTC
CAPS_ALL = 0x1FFF
CAP_RAM_STREAM = 1 << 15
CAPS_WITHOUT_EXTENSIONS = CAPS_ALL & ~(1 << 9)
FIGURE_UID = 0xE0040350DEADBEEF
FIGURE_RUID = "EFBEADDE500304E0"  # the same UID in content path order
GLOBAL_RUID = "0000000000000000"
ORIGINAL_BUILD = 1620325289
# the CFW presents the original firmware 3.4.0 towards the API host, its own build in X-CFW-Build
OFW_BUILD = 1779199517
CFW_AGENT = f"TB/{OFW_BUILD} SP/1 HW/16"


def api(method, path, body=None, headers=None):
    conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=30)
    try:
        conn.request(method, path, json.dumps(body) if isinstance(body, dict) else body, headers or {})
        resp = conn.getresponse()
        return resp.status, resp.read().decode(errors="replace")
    finally:
        conn.close()


def api_bytes(method, path):
    conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=30)
    try:
        conn.request(method, path)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def api_json(method, path, body=None):
    status, text = api(method, path, body)
    return status, json.loads(text)


def persist():
    # API changes live in memory until written; the server reloads the written files within a main loop
    # pass plus the file time granularity (see test_cloud_proxy.setting)
    assert api("GET", "/api/triggerWriteConfig")[0] == 200
    time.sleep(1.2)


def set_setting(name, value, overlay=None):
    value = str(value).lower() if isinstance(value, bool) else str(value)
    assert api("POST", f"/api/settings/set/{name}" + (f"?overlay={overlay}" if overlay else ""), value)[0] == 200
    persist()


def reset_setting(name, overlay=None):
    assert api("POST", f"/api/settings/reset/{name}" + (f"?overlay={overlay}" if overlay else ""))[0] == 200
    persist()


def setting_value(name, overlay=None):
    return api("GET", f"/api/settings/get/{name}" + (f"?overlay={overlay}" if overlay else ""))[1]


def wait_until(condition, timeout=5.0):
    deadline = time.time() + timeout
    while not condition():
        assert time.time() < deadline, "condition not met in time"
        time.sleep(0.1)


class BoxStart:
    """uptime and sequence numbers of the log records of one start of the box"""

    def __init__(self, sequence):
        self.uptime = 1000 * sequence
        self.sequence = sequence

    def next(self):
        self.uptime += 100
        self.sequence += 1
        return {"uptime": self.uptime, "sequence": self.sequence}


def freshness(box):
    status, _, body = box.request("POST", "/v1/freshness-check", cfw.freshness_request(FIGURE_UID, 0x6AB13B80))
    assert status == 200, body
    return cfw.fields(body)


def files(answer, ruid):
    return [value[8:] for field, value in answer if field == 100 and value[:8] == bytes.fromhex(ruid)]


def box_entry(box):
    # a new box writes its overlay to the config, and the server reloads the config file a moment
    # later; while it does, the box may be missing from the list for a short time
    for _ in range(50):
        status, data = api_json("GET", "/api/cfw/boxes")
        assert status == 200
        entry = next((e for e in data["boxes"] if e["commonName"].lower() == box.mac), None)
        if entry is not None:
            return entry
        time.sleep(0.1)
    raise AssertionError("box %s not in /api/cfw/boxes" % box.mac)


def ota(box, version, rolled_back=0):
    """item 3 of a box running build version: the CFW sends it in X-CFW-Build and the original firmware's build
    as cv; the original firmware sends its own build as cv"""
    if "X-CFW-Build" in box.headers:
        return box.request("GET", f"/v1/ota/3?cv={OFW_BUILD}", headers=cfw.update_headers(version, rolled_back))
    return box.request("GET", f"/v1/ota/3?cv={version}")


def upload(image, channel):
    boundary = uuid.uuid4().hex
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"ng-cfw.bin\"\r\n"
            f"Content-Type: application/octet-stream\r\n\r\n").encode() + image + f"\r\n--{boundary}--\r\n".encode()
    status, text = api("POST", f"/api/cfw/firmware/upload?channel={channel}", body, {"Content-Type": f"multipart/form-data; boundary={boundary}"})
    return status, json.loads(text)


def upload_query(image, query):
    boundary = uuid.uuid4().hex
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"image.bin\"\r\n"
            f"Content-Type: application/octet-stream\r\n\r\n").encode() + image + f"\r\n--{boundary}--\r\n".encode()
    status, text = api("POST", f"/api/cfw/firmware/upload?{query}", body, {"Content-Type": f"multipart/form-data; boundary={boundary}"})
    return status, json.loads(text)


def global_report(timestamp, speaker=None):
    """settings change report of the global file: LED dimmed, both-ears switch-off on, slap and
    volume lock on, headphones 15 and, if given, the speaker limit"""
    packed = 3 | (1 << 8) | (1 << 9) | (1 << 10) | (2 << 14) | (1 << 16) | ((1 << 7) if speaker is not None else 0)
    values = ((speaker or 0) << 16) | (15 << 20) | (0b111 << 24) | (1 << 27) | (1 << 29)
    return bytes(8) + struct.pack("<III", packed, values, timestamp)


@pytest.fixture(scope="module", autouse=True)
def cfw_enabled():
    """the CFW support is off by default (as without it); these tests need it on"""
    set_setting("cfw.enabled", True)
    yield
    set_setting("cfw.enabled", False)


@pytest.fixture(scope="module")
def box():
    b = Box("deadbeefcf01", SANDBOX, BASE.hostname, HTTPS_API_PORT, user_agent=CFW_AGENT, headers={"X-CFW-Build": str(BUILD)})
    assert b.request("GET", "/v1/time")[0] == 200
    yield b
    b.close()


@pytest.fixture(scope="module")
def box_id(box):
    return box_entry(box)["id"]


@pytest.fixture(scope="module")
def start():
    return BoxStart(sequence=10)


def send_hello(box, start, capabilities=CAPS_ALL):
    box.rtnl(cfw.hello(BUILD, capabilities, **start.next()))
    wait_until(lambda: box_entry(box)["helloValid"] and box_entry(box)["capabilities"] == capabilities)


def test_hello_in_freshness_answer(box):
    # old-style limits, taken over when the first CFW box connects
    set_setting("toniebox.max_vol_spk", 1)
    set_setting("toniebox.slap_enabled", False)
    assert setting_value("cfw.show_tag_settings") == "false" and setting_value("cfw.show_box_settings") == "false"
    answer = freshness(box)
    assert (101, 1) in answer, answer
    assert {3, 7} <= {field for field, _ in answer}


def test_hello_answer_is_recorded(box, start):
    send_hello(box, start)
    entry = box_entry(box)
    assert entry["isCfw"] and entry["version"] == BUILD


def test_hello_on_each_log_connection(box, start):
    """command 63 once per log connection of a box that is known by its X-CFW-Build header"""
    for _ in range(2):
        sock = box.rtnl(cfw.record(8672, bytes(12), group=27, **start.next()), keep_open=True)
        try:
            reader = cfw.FrameReader(sock)
            frames = []
            wait_until(lambda: frames.extend(reader.frames(0.5)) or [(1, 63)] in frames, timeout=10)
            sock.sendall(cfw.record(8672, bytes(12), group=27, **start.next()))
            frames.extend(reader.frames(1.5))
            assert frames.count([(1, 63)]) == 1, frames
        finally:
            sock.close()


def test_no_hello_on_the_log_connection_of_the_original_firmware():
    other = Box("deadbeefcf09", SANDBOX, BASE.hostname, HTTPS_API_PORT, user_agent=f"TB/{ORIGINAL_BUILD} SP/1 HW/16")
    try:
        assert other.request("GET", "/v1/time")[0] == 200
        sock = other.rtnl(cfw.record(8672, bytes(12), group=27, uptime=1000, sequence=1), keep_open=True)
        try:
            assert cfw.FrameReader(sock).frames(2.0) == []
        finally:
            sock.close()
    finally:
        other.close()


def test_box_host_is_offered_for_a_new_box(box):
    # the address the boxes use, for the server line of a new box's card
    freshness(box)
    status, data = api_json("GET", "/api/cfw/boxHost")
    assert status == 200 and data["host"] == box.host, data
    assert data["apiPort"] > 0


def test_first_cfw_box_shows_the_settings_once(box, start):
    wait_until(lambda: setting_value("cfw.show_box_settings") == "true")
    assert setting_value("cfw.show_tag_settings") == "true"
    # 50 % -> step 9, slap to skip off -> slap lock
    assert setting_value("cfw.box.speaker_limit") == "9" and setting_value("cfw.box.slap_lock") == "true"
    assert setting_value("cfw.box.headphone_limit") == "15"
    # switched off by the user: a later hello does not switch it on again
    set_setting("cfw.show_tag_settings", False)
    send_hello(box, start)
    time.sleep(1.2)
    assert setting_value("cfw.show_tag_settings") == "false"


def test_volume_fields_dropped_after_hello(box):
    fields = {field for field, _ in freshness(box)}
    assert 3 not in fields and 7 not in fields and 101 in fields


def test_profile_is_delivered(box):
    # 3 and 4 are no LED levels
    for level in (3, 4):
        assert api("POST", f"/api/cfw/tag?ruid={FIGURE_RUID}", {"kind": "profile", "profile": {"ledLevel": level}})[0] == 400
    profile = {"resume": True, "sleepMinutes": 30, "ledLevel": 2}
    assert api("POST", f"/api/cfw/tag?ruid={FIGURE_RUID}", {"kind": "profile", "profile": profile})[0] == 200
    tag = api_json("GET", f"/api/cfw/tag?ruid={FIGURE_RUID}")[1]
    assert tag["kind"] == "profile" and tag["profile"]["resume"] is True and tag["profile"]["sleepMinutes"] == 30
    assert tag["profile"]["shuffle"] is None

    delivered = files(freshness(box), FIGURE_RUID)
    assert len(delivered) == 1 and delivered[0][4] == 1 and delivered[0][5] == 1
    assert cfw.tbs_body(delivered[0]) == bytes([0x01, 1, 1, 0x03, 2, 30, 0, 0x06, 1, 2])
    # the server knows the box holds it now
    assert not files(freshness(box), FIGURE_RUID)


def test_every_start_gets_every_file_again(box, start):
    profile = {"resume": True, "sleepMinutes": 30, "ledLevel": 2}
    assert api("POST", f"/api/cfw/tag?ruid={FIGURE_RUID}", {"kind": "profile", "profile": profile})[0] == 200
    files(freshness(box), FIGURE_RUID)
    assert not files(freshness(box), FIGURE_RUID)
    time.sleep(2)
    start.__init__(sequence=1)
    box.rtnl(cfw.hello(BUILD, CAPS_ALL, **start.next()))
    wait_until(lambda: files(freshness(box), FIGURE_RUID))


def test_files_of_the_first_answer_of_a_start_stay_held(box, start):
    profile = {"resume": False, "sleepMinutes": 15, "ledLevel": 1}
    assert api("POST", f"/api/cfw/tag?ruid={FIGURE_RUID}", {"kind": "profile", "profile": profile})[0] == 200
    time.sleep(1)
    start.__init__(sequence=1)
    files(freshness(box), FIGURE_RUID)
    box.rtnl(cfw.hello(BUILD, CAPS_ALL, **start.next()))
    time.sleep(1)
    assert not files(freshness(box), FIGURE_RUID)


def test_files_of_an_answer_the_box_lost_go_again(box, box_id, start):
    # without remote control: the profile goes in freshness answers only, not by command 64
    set_setting("cfw.remote_control", False, box_id)
    try:
        profile = {"resume": True, "sleepMinutes": 20, "ledLevel": 2}
        assert api("POST", f"/api/cfw/tag?ruid={FIGURE_RUID}", {"kind": "profile", "profile": profile})[0] == 200
        time.sleep(1)
        start.__init__(sequence=1)
        assert files(freshness(box), FIGURE_RUID)  # lost on the way to the box
        time.sleep(1)
        assert not files(freshness(box), FIGURE_RUID)  # the retry, answered with the hello
        box.rtnl(cfw.hello(BUILD, CAPS_ALL, **start.next()))
        wait_until(lambda: files(freshness(box), FIGURE_RUID))
    finally:
        reset_setting("cfw.remote_control", box_id)


def test_event_tag_round_trip():
    ruid = "11223344556677E0"
    event = {"tones": False, "temporary": False, "actions": [{"action": 13, "mode": 0, "value": 0}, {"action": 9, "mode": 1, "value": 6}]}
    assert api("POST", f"/api/cfw/tag?ruid={ruid}", {"kind": "event", "event": event})[0] == 200
    assert api_json("GET", f"/api/cfw/tag?ruid={ruid}")[1]["event"] == event
    tags = api_json("GET", "/api/cfw/tags")[1]["tags"]
    assert next(tag for tag in tags if tag["ruid"] == ruid)["kind"] == "event"
    # the idle power-off times take the whole 16-bit parameter as minutes
    event = {"tones": True, "temporary": False, "actions": [{"action": 17, "mode": 0, "value": 30}, {"action": 18, "mode": 0, "value": 65535}]}
    assert api("POST", f"/api/cfw/tag?ruid={ruid}", {"kind": "event", "event": event})[0] == 200
    assert api_json("GET", f"/api/cfw/tag?ruid={ruid}")[1]["event"] == event
    # box settings until switch-off, with a one-time sleep timer for the next figure
    event = {"tones": True, "temporary": True, "actions": [{"action": 15, "mode": 1, "value": 0}, {"action": 19, "mode": 0, "value": 30}]}
    assert api("POST", f"/api/cfw/tag?ruid={ruid}", {"kind": "event", "event": event})[0] == 200
    assert api_json("GET", f"/api/cfw/tag?ruid={ruid}")[1]["event"] == event
    # "none" replaces it with an empty profile
    assert api("POST", f"/api/cfw/tag?ruid={ruid}", {"kind": "none"})[0] == 200
    assert api_json("GET", f"/api/cfw/tag?ruid={ruid}")[1]["kind"] == "none"


def test_invalid_values_are_refused():
    for body in ({"kind": "profile", "profile": {"speakerLimit": 16}},
                 {"kind": "profile", "profile": {"sleepMinutes": 1.5}},
                 {"kind": "profile", "profile": {"sleepMinutes": -1}},
                 {"kind": "event", "event": {"actions": [{"action": 20, "mode": 0, "value": 0}]}},
                 {"kind": "event", "event": {"actions": [{"action": 1, "mode": 0, "value": 16384}]}},
                 {"kind": "event", "event": {"actions": []}},
                 {"kind": "other"}):
        assert api("POST", f"/api/cfw/tag?ruid={FIGURE_RUID}", body)[0] == 400, body


def test_box_settings_are_delivered(box, box_id):
    files(freshness(box), GLOBAL_RUID)  # whatever the box gets first
    try:
        set_setting("cfw.box.both_ears_off", False)
        set_setting("cfw.box.headphone_limit", 12, box_id)
        delivered = files(freshness(box), GLOBAL_RUID)
        assert len(delivered) == 1 and delivered[0][4] == 3
        # speaker 9, headphones 12 (this box), LED on, both ears off, slap lock, tilt and volume unlocked
        assert cfw.tbs_body(delivered[0]) == bytes([0x04, 1, 9, 0x05, 1, 12, 0x06, 1, 0, 0x07, 1, 0, 0x08, 1, 1, 0x09, 1, 0, 0x0A, 1, 0])
        assert not files(freshness(box), GLOBAL_RUID)
        # an idle power-off time other than 10 minutes is a 2-byte record
        set_setting("cfw.box.idle_off_station", 1440, box_id)
        delivered = files(freshness(box), GLOBAL_RUID)
        assert len(delivered) == 1 and cfw.tbs_body(delivered[0])[-4:] == bytes([0x0C, 2, 0xA0, 0x05])
    finally:
        set_setting("cfw.box.both_ears_off", True)
        reset_setting("cfw.box.headphone_limit", box_id)
        reset_setting("cfw.box.idle_off_station", box_id)


def test_led_permanently_dimmed(box, box_id):
    files(freshness(box), GLOBAL_RUID)
    try:
        set_setting("toniebox.led", 6, box_id)
        answer = freshness(box)
        # the global file has the CFW's own level, field 8 the nearest one of the original
        assert cfw.tbs_body(files(answer, GLOBAL_RUID)[0])[6:9] == bytes([0x06, 1, 6])
        assert dict(answer)[8] == 2
    finally:
        reset_setting("toniebox.led", box_id)


def test_own_old_settings_of_a_box_are_taken_over(box, box_id, start):
    try:
        # 25 % and slap to skip on, set for this box only before it ran the CFW
        set_setting("toniebox.max_vol_spk", 0, box_id)
        set_setting("toniebox.slap_enabled", True, box_id)
        send_hello(box, start)
        wait_until(lambda: setting_value("cfw.box.speaker_limit", box_id) == "6")
        assert setting_value("cfw.box.slap_lock", box_id) == "false"
        shown = {o["ID"]: o for o in api_json("GET", f"/api/settings/getIndex?overlay={box_id}&nolevel=true")[1]["options"]}
        assert shown["toniebox.max_vol_spk"]["value"] == 0 and shown["toniebox.max_vol_spk"].get("derived") is True
    finally:
        reset_setting("cfw.box.speaker_limit", box_id)
        reset_setting("cfw.box.slap_lock", box_id)


def test_original_box_gets_rounded_limits():
    other = Box("deadbeefcf03", SANDBOX, BASE.hostname, HTTPS_API_PORT, user_agent=f"TB/{ORIGINAL_BUILD} SP/1 HW/16")
    try:
        assert other.request("GET", "/v1/time")[0] == 200
        set_setting("cfw.box.speaker_limit", 8)
        set_setting("cfw.box.headphone_limit", 13)
        answer = dict(freshness(other))
        # nearest of the steps 6/9/12/15: 8 -> 50 %, 13 -> 75 %; slap lock -> slap to skip off; no files
        assert answer[3] == 1 and answer[7] == 2 and answer[4] == 0 and 100 not in answer, answer
        # the box's settings show the values it gets
        shown = {o["ID"]: o for o in api_json("GET", "/api/settings/getIndex?overlay=deadbeefcf03&nolevel=true")[1]["options"]}
        assert shown["toniebox.max_vol_spk"]["value"] == 1 and shown["toniebox.max_vol_spk"]["derived"] is True
        assert shown["toniebox.slap_enabled"]["value"] is False
        # an old setting of this box still wins
        set_setting("toniebox.max_vol_spk", 2, "deadbeefcf03")
        assert dict(freshness(other))[3] == 2
        # CFW box settings hidden, but forced for this box: what its dialog shows applies
        set_setting("cfw.show_box_settings", False)
        assert dict(freshness(other))[7] == 3  # the old global headphone limit 100 %
        set_setting("cfw.force_box_settings", True, "deadbeefcf03")
        set_setting("cfw.box.headphone_limit", 8, "deadbeefcf03")
        assert dict(freshness(other))[7] == 1  # step 8 -> step 9 = 50 %
    finally:
        set_setting("cfw.show_box_settings", True)
        set_setting("cfw.box.speaker_limit", 9)
        set_setting("cfw.box.headphone_limit", 15)
        other.close()


def test_settings_report_from_box(box, start):
    timestamp = int(time.time()) + 100
    # figure 0102030405060708: shuffle on (presence bit 5, value bit 13), volume lock on
    payload = bytes.fromhex("0102030405060708") + struct.pack("<III", 1 | (1 << 5) | (1 << 13), (1 << 26) | (1 << 29), timestamp)
    box.rtnl(cfw.record(cfw.FUNC_SETTINGS_CHANGED, payload, **start.next()))
    wait_until(lambda: api_json("GET", "/api/cfw/tag?ruid=0102030405060708")[1]["kind"] == "profile")
    tag = api_json("GET", "/api/cfw/tag?ruid=0102030405060708")[1]
    assert tag["origin"] == "box" and tag["timestamp"] == timestamp
    assert tag["profile"]["shuffle"] is True and tag["profile"]["volumeLock"] is True and tag["profile"]["resume"] is None
    # the box holds that file: it is not sent back
    assert not files(freshness(box), "0102030405060708")


def test_box_settings_report_becomes_box_setting(box, box_id, start):
    files(freshness(box), GLOBAL_RUID)
    timestamp = int(time.time()) + 100
    try:
        box.rtnl(cfw.record(cfw.FUNC_SETTINGS_CHANGED, global_report(timestamp, speaker=5), **start.next()))
        wait_until(lambda: setting_value("cfw.box.speaker_limit", box_id) == "5")
        assert setting_value("toniebox.led", box_id) == "2" and setting_value("cfw.box.volume_lock", box_id) == "true"
        assert setting_value("cfw.box.speaker_limit") == "9"
        time.sleep(1.2)
        assert not files(freshness(box), GLOBAL_RUID)

        # the box removed its speaker limit (mode clear): it gets teddyCloud's value again, at once by
        # command 64 as it has remote control
        sock = box.rtnl(cfw.record(cfw.FUNC_SETTINGS_CHANGED, global_report(timestamp + 1), **start.next()), keep_open=True)
        try:
            reader = cfw.FrameReader(sock)
            frames = []

            def pushed():
                frames.extend(reader.frames(0.5))
                return any(dict(frame).get(1) == 64 and cfw.tbs_body(dict(frame)[3][8:])[:3] == bytes([0x04, 1, 9]) for frame in frames)

            wait_until(pushed, timeout=10)
        finally:
            sock.close()
        assert setting_value("cfw.box.speaker_limit", box_id) == "9"
    finally:
        for name in ("cfw.box.speaker_limit", "cfw.box.headphone_limit", "toniebox.led", "cfw.box.both_ears_off", "cfw.box.slap_lock", "cfw.box.tilt_lock", "cfw.box.volume_lock"):
            reset_setting(name, box_id)


def test_idle_times_report_becomes_box_setting(box, box_id, start):
    files(freshness(box), GLOBAL_RUID)
    timestamp = int(time.time()) + 200
    try:
        # an event tag set 2 minutes on battery and 1440 on the station: the sixth number of the report.
        # With the speaker limit teddyCloud has (a report without it would make teddyCloud send its own)
        report = global_report(timestamp, speaker=9)
        packed = struct.unpack_from("<I", report, 8)[0] | (1 << 17) | (1 << 18)
        report = report[:8] + struct.pack("<I", packed) + report[12:] + struct.pack("<I", 2 | (1440 << 16))
        box.rtnl(cfw.record(cfw.FUNC_SETTINGS_CHANGED, report, **start.next()))
        wait_until(lambda: setting_value("cfw.box.idle_off_station", box_id) == "1440")
        assert setting_value("cfw.box.idle_off_battery", box_id) == "2" and setting_value("cfw.box.idle_off_station") == "10"
        time.sleep(1.2)
        assert not files(freshness(box), GLOBAL_RUID)

        # a report without them: the box keeps 10 minutes, also when the global value differs
        set_setting("cfw.box.idle_off_battery", 30)
        box.rtnl(cfw.record(cfw.FUNC_SETTINGS_CHANGED, global_report(timestamp + 1), **start.next()))
        wait_until(lambda: setting_value("cfw.box.idle_off_battery", box_id) == "10")
    finally:
        reset_setting("cfw.box.idle_off_battery")
        for name in ("cfw.box.idle_off_battery", "cfw.box.idle_off_station", "cfw.box.speaker_limit", "cfw.box.headphone_limit", "toniebox.led", "cfw.box.both_ears_off", "cfw.box.slap_lock", "cfw.box.tilt_lock", "cfw.box.volume_lock"):
            reset_setting(name, box_id)


def test_event_tag_for_box_without_extensions(box, start):
    ruid = "AABBCCDD000004E0"
    event = {"tones": True, "actions": [{"action": 1, "mode": 0, "value": 0}, {"action": 2, "mode": 2, "value": 0}, {"action": 13, "mode": 0, "value": 0}]}
    try:
        # a new start of the box, with a firmware without bit 9
        start.__init__(sequence=20)
        send_hello(box, start, capabilities=CAPS_WITHOUT_EXTENSIONS)
        assert api("POST", f"/api/cfw/tag?ruid={ruid}", {"kind": "event", "event": event})[0] == 200
        delivered = files(freshness(box), ruid)
        # only the actions 1 to 9 in mode toggle: the meaning of the others would change
        assert len(delivered) == 1 and cfw.tbs_body(delivered[0]) == bytes([0x10, 3, 1, 0, 0])
        only_global = {"tones": True, "actions": [{"action": 13, "mode": 0, "value": 0}]}
        assert api("POST", f"/api/cfw/tag?ruid={ruid}", {"kind": "event", "event": only_global})[0] == 200
        assert not files(freshness(box), ruid)
    finally:
        api("POST", f"/api/cfw/tag?ruid={ruid}", {"kind": "none"})
        start.__init__(sequence=10)
        send_hello(box, start)


def test_temporary_event_tag_only_for_box_with_the_feature(box, start):
    ruid = "AABBCCDD000005E0"
    event = {"tones": True, "temporary": True, "actions": [{"action": 15, "mode": 1, "value": 0}]}
    try:
        # the box of this test lacks bit 13: it would keep the settings
        assert api("POST", f"/api/cfw/tag?ruid={ruid}", {"kind": "event", "event": event})[0] == 200
        assert not files(freshness(box), ruid)
        start.__init__(sequence=20)
        send_hello(box, start, capabilities=CAPS_ALL | 1 << 13)
        delivered = files(freshness(box), ruid)
        assert len(delivered) == 1 and cfw.tbs_body(delivered[0]).endswith(bytes([0x12, 1, 1]))
    finally:
        api("POST", f"/api/cfw/tag?ruid={ruid}", {"kind": "none"})
        start.__init__(sequence=10)
        send_hello(box, start)

def test_remote_command_reaches_the_box(box, box_id, start):
    sock = box.rtnl(cfw.hello(BUILD, CAPS_ALL, **start.next()), keep_open=True)
    try:
        reader = cfw.FrameReader(sock)
        status, text = api("POST", f"/api/cfw/remote?overlay={box_id}", {"command": "volume", "volume": 9})
        assert status == 200, text
        frames = []
        wait_until(lambda: frames.extend(reader.frames(0.5)) or [(1, 70), (3, b"\x09")] in frames, timeout=10)
        # no sequence numbers: the box closes the connection on one it does not expect
        assert all(field != 2 for frame in frames for field, _ in frame)
    finally:
        sock.close()


def test_hello_asks_for_the_status(box, box_id, start):
    """a box reports changes of its status only after a remote command on its log connection: each hello
    gets the status command, so the status and the MQTT entities follow the box without other commands"""
    for _ in range(2):
        sock = box.rtnl(cfw.hello(BUILD, CAPS_ALL, **start.next()), keep_open=True)
        try:
            reader = cfw.FrameReader(sock)
            frames = []
            wait_until(lambda: frames.extend(reader.frames(0.5)) or [(1, 72)] in frames, timeout=10)
        finally:
            sock.close()
    set_setting("cfw.remote_control", False, box_id)
    try:
        sock = box.rtnl(cfw.hello(BUILD, CAPS_ALL, **start.next()), keep_open=True)
        try:
            frames = cfw.FrameReader(sock).frames(2)
            assert [(1, 72)] not in frames
        finally:
            sock.close()
    finally:
        reset_setting("cfw.remote_control", box_id)


def test_remote_control_through_mqtt(box, box_id, start):
    # Home Assistant: buttons, volume and play tag on the MQTT device of the box, and its state
    broker = MqttBroker()
    sock = None
    status = struct.pack("<9I", 2, 0, 0, 0, 3, 0, 5 | (15 << 8), 0, 0)
    try:
        box.rtnl(cfw.record(cfw.FUNC_STATUS, status, **start.next()))
        set_setting("mqtt.hostname", "127.0.0.1")
        set_setting("mqtt.port", broker.port)
        set_setting("mqtt.enabled", True)
        pause = f"/box/{box_id}/CfwPause/set".lower()
        wait_until(lambda: any(t.lower().endswith(pause) for t in list(broker.subscribed)), timeout=30)
        base = next(t for t in list(broker.subscribed) if t.lower().endswith(pause))[: -len("/CfwPause/set")]
        # the discovery of every box known so far comes first: as long as the subscription above
        wait_until(lambda: any("CfwVolume" in t and t.endswith("/config") for t in list(broker.published)), timeout=30)

        sock = box.rtnl(cfw.hello(BUILD, CAPS_ALL, **start.next()), keep_open=True)
        reader = cfw.FrameReader(sock)
        broker.publish(base + "/CfwPause/set", "PRESS")
        broker.publish(base + "/CfwVolume/set", "11")
        frames = []
        wait_until(lambda: frames.extend(reader.frames(0.5)) or (any((1, 65) in f for f in frames) and [(1, 70), (3, b"\x0b")] in frames), timeout=10)

        box.rtnl(cfw.record(cfw.FUNC_STATUS, status, **start.next()))
        wait_until(lambda: broker.value(base + "/CfwState") == "playing")
        assert broker.value(base + "/CfwChapter") == "3" and broker.value(base + "/CfwVolume") == "5"
    finally:
        set_setting("mqtt.enabled", False)
        reset_setting("mqtt.hostname")
        reset_setting("mqtt.port")
        if sock:
            sock.close()
        broker.close()


def test_update_check_now_without_assignment(box, box_id, start):
    # automatic delivery: "now" without a build only starts the check and keeps the assignment as it is
    sock = box.rtnl(cfw.hello(BUILD, CAPS_ALL, **start.next()), keep_open=True)
    try:
        reader = cfw.FrameReader(sock)
        status, text = api("POST", f"/api/cfw/deliver?overlay={box_id}", {"now": True})
        assert status == 200, text
        frames = []
        wait_until(lambda: frames.extend(reader.frames(0.5)) or any((1, 73) in frame for frame in frames), timeout=10)
        assert box_entry(box)["update"]["target"] == 0
    finally:
        sock.close()


def test_remote_command_after_a_silent_minute(box, box_id, start):
    # the box logs only on events; its log connection must outlast the server's 60 s request timeout
    sock = box.rtnl(cfw.hello(BUILD, CAPS_ALL, **start.next()), keep_open=True)
    try:
        reader = cfw.FrameReader(sock)
        frames = []
        deadline = time.time() + 70
        while time.time() < deadline:
            frames.extend(reader.frames(1))
        status, text = api("POST", f"/api/cfw/remote?overlay={box_id}", {"command": "volume", "volume": 7})
        assert status == 200, text
        wait_until(lambda: frames.extend(reader.frames(0.5)) or [(1, 70), (3, b"\x07")] in frames, timeout=10)
    finally:
        sock.close()


def test_remote_result_and_status(box, box_id, start):
    status = struct.pack("<9I", 2, 0xDEADBEEF, 0xE0040350, 0x6AB13B80, 2, 120, 6 | (15 << 8), 3900 | (1 << 31), 0b001)
    box.rtnl(cfw.record(cfw.FUNC_REMOTE_RESULT, struct.pack("<III", 72, 0, 0), **start.next()),
             cfw.record(cfw.FUNC_STATUS, status, **start.next()))
    wait_until(lambda: "status" in api_json("GET", f"/api/cfw/status?overlay={box_id}")[1])
    data = api_json("GET", f"/api/cfw/status?overlay={box_id}")[1]
    assert data["status"]["state"] == "playing" and data["status"]["ruid"] == FIGURE_RUID
    assert data["status"]["volume"] == 6 and data["status"]["limit"] == 15 and data["status"]["charging"] is True
    assert data["status"]["locks"] == {"slap": True, "tilt": False, "volume": False}
    assert data["lastResult"]["command"] == 72 and data["lastResult"]["result"] == 0


def ogg_granule(block):
    """the granule position of the last Ogg page in a TAF block that ends a packet"""
    pos, granule = 0, None
    while pos + 27 <= len(block) and block[pos:pos + 4] == b"OggS":
        segments = block[pos + 26]
        size = 27 + segments + sum(block[pos + 27:pos + 27 + segments])
        if pos + size > len(block):
            break
        value = struct.unpack_from("<Q", block, pos + 6)[0]
        if value != 2**64 - 1:
            granule = value
        pos += size
    return granule


def test_virtual_tonie_plays_library_content(box, box_id, start):
    """a TAF of the library played on the box without a tag: a hidden content entry of its own per
    audio id, which the box's content request gets and which never becomes the box's last tonie"""
    taf = os.path.join(SANDBOX, "data", "library", "__virtual.taf")
    os.makedirs(os.path.dirname(taf), exist_ok=True)
    with open(os.path.join(os.path.dirname(__file__), "..", "..", "contrib", "data", "www", "cfw", "event-notice-en.taf"), "rb") as f:
        expected = f.read()
    with open(taf, "wb") as f:
        f.write(expected)
    sock = box.rtnl(cfw.hello(BUILD, CAPS_ALL, **start.next()), keep_open=True)
    try:
        reader = cfw.FrameReader(sock)
        last = api("GET", f"/api/settings/get/internal.last_ruid?overlay={box_id}")[1]
        status, text = api("POST", f"/api/cfw/remote?overlay={box_id}", {"command": "play", "file": "__virtual.taf"})
        assert status == 200, text
        frames = []
        wait_until(lambda: frames.extend(reader.frames(0.5)) or any((1, 71) in f for f in frames), timeout=10)
        args = next(v for f in frames if (1, 71) in f for field, v in f if field == 3)
        ruid = args.hex().upper()
        assert ruid.endswith("76697274")
        status, _, body = box.request("GET", f"/v1/content/{ruid}")
        assert status == 200 and body == expected
        assert api("GET", f"/api/settings/get/internal.last_ruid?overlay={box_id}")[1] == last
        # neither the content request nor a claim shows the virtual tonie among the tonies
        box.request("GET", f"/v1/claim/{ruid}")
        assert api_json("GET", f"/content/json/get/{ruid.lower()}?overlay={box_id}")[1]["hide"] is True
        # a library file keeps its own name and picture, only the tonie of a URL is named Stream
        tag = next(t for t in api_json("GET", f"/api/getTagIndex?overlay={box_id}")[1]["tags"] if t["ruid"].upper() == ruid)
        assert tag.get("sourceInfo", {}).get("series") != "Stream"

        playing = struct.pack("<9I", 2, int.from_bytes(args[:4], "little"), int.from_bytes(args[4:], "little"), 0, 0, 0, 6 | (15 << 8), 0, 0)
        box.rtnl(cfw.record(cfw.FUNC_REMOTE_RESULT, struct.pack("<III", 71, 0, 0), **start.next()),
                 cfw.record(cfw.FUNC_STATUS, playing, **start.next()))
        wait_until(lambda: api_json("GET", f"/api/cfw/status?overlay={box_id}")[1]["status"]["ruid"] == ruid)
        data = api_json("GET", f"/api/cfw/status?overlay={box_id}")[1]["status"]
        assert data["remotePlay"] is True and data["file"] == "__virtual.taf"
        # the seconds played: the granule position of the last block read (block 3, the header included)
        at_block_3 = struct.pack("<9I", 2, int.from_bytes(args[:4], "little"), int.from_bytes(args[4:], "little"), 0, 0, 3, 6 | (15 << 8), 0, 0)
        box.rtnl(cfw.record(cfw.FUNC_STATUS, at_block_3, **start.next()))
        wait_until(lambda: api_json("GET", f"/api/cfw/status?overlay={box_id}")[1]["status"]["position"] == 3)
        assert api_json("GET", f"/api/cfw/status?overlay={box_id}")[1]["status"]["seconds"] == pytest.approx(ogg_granule(expected[2 * 4096:3 * 4096]) / 48000)
        assert api("POST", f"/api/cfw/remote?overlay={box_id}", {"command": "play", "file": "missing.taf"})[0] == 400
    finally:
        sock.close()
        os.remove(taf)


def test_play_of_a_url_gets_a_new_hidden_stream_tonie_each_time(box, box_id, start):
    """a URL played on the box: a hidden stream tonie of its own per play, named in the answer, so the
    box never continues an older stream it holds; the one of the previous play is deleted"""
    sock = box.rtnl(cfw.hello(BUILD, CAPS_ALL, **start.next()), keep_open=True)
    try:
        reader = cfw.FrameReader(sock)
        ruids = []
        for n in range(2):
            url = f"http://127.0.0.1:9/stream{n}.mp3"
            status, text = api("POST", f"/api/cfw/remote?overlay={box_id}", {"command": "play", "url": url})
            assert status == 200, text
            ruid = json.loads(text)["ruid"].lower()
            assert ruid.endswith("76697274")
            frames = []
            wait_until(lambda: frames.extend(reader.frames(0.5)) or any((1, 71) in f for f in frames), timeout=10)
            args = next(v for f in frames if (1, 71) in f for field, v in f if field == 3)
            assert args.hex() == ruid
            entry = api_json("GET", f"/content/json/get/{ruid}?overlay={box_id}")[1]
            assert entry["source"] == url and entry["hide"] is True and entry["nocloud"] is True
            # the tag list names it Stream, with its picture, instead of its RUID
            tag = next(t for t in api_json("GET", f"/api/getTagIndex?overlay={box_id}")[1]["tags"] if t["ruid"].lower() == ruid)
            assert tag["sourceInfo"]["series"] == "Stream" and tag["sourceInfo"]["picture"] == "/img_cfw_stream.png"
            box.request("GET", f"/v1/claim/{ruid.upper()}")
            assert api_json("GET", f"/content/json/get/{ruid}?overlay={box_id}")[1]["hide"] is True
            # kept with the box state, so the next play deletes it also after a restart of TeddyCloud
            state = json.load(open(os.path.join(SANDBOX, "config", "cfw", "boxes", f"{box_id}.json")))
            assert state["streamRuid"].lower() == ruid
            ruids.append(ruid)
        assert ruids[0] != ruids[1]
        old = os.path.join(SANDBOX, "data", "content", "default", ruids[0][:8].upper(), ruids[0][8:].upper() + ".json")
        assert not os.path.exists(old) and not os.path.exists(os.path.dirname(old))
        # the box reports the deleted one until it starts the new one: asking for its status creates nothing
        previous = bytes.fromhex(ruids[0])
        playing = struct.pack("<9I", 2, int.from_bytes(previous[:4], "little"), int.from_bytes(previous[4:], "little"), 0, 0, 5, 6 | (15 << 8), 0, 0)
        box.rtnl(cfw.record(cfw.FUNC_STATUS, playing, **start.next()))
        wait_until(lambda: api_json("GET", f"/api/cfw/status?overlay={box_id}")[1]["status"]["ruid"].lower() == ruids[0])
        status_entry = api_json("GET", f"/api/cfw/status?overlay={box_id}")[1]["status"]
        assert "seconds" not in status_entry and "file" not in status_entry
        assert not os.path.exists(old) and not os.path.exists(os.path.dirname(old))
        # the box still holds the deleted one on its card and claims it: it is not created again
        status, _, _ = box.request("GET", f"/v1/claim/{ruids[0].upper()}")
        assert status == 204
        assert not os.path.exists(old) and not os.path.exists(os.path.dirname(old))
        # nor by the freshness check, which marks it outdated, so the box frees its copy first
        uid = int.from_bytes(bytes.fromhex(ruids[0]), "little")
        status, _, body = box.request("POST", "/v1/freshness-check", cfw.freshness_request(uid, 0x6AB13B80))
        assert status == 200, body
        assert (1, struct.pack("<Q", uid)) in cfw.fields(body)
        assert not os.path.exists(old) and not os.path.exists(os.path.dirname(old))
        assert api("POST", f"/api/cfw/remote?overlay={box_id}", {"command": "play", "url": "no-url"})[0] == 400
    finally:
        sock.close()


def ogg_pages(data):
    """the header type flags of the Ogg pages in data, in order"""
    pos, flags = 0, []
    while pos + 27 <= len(data) and data[pos:pos + 4] == b"OggS":
        segments = data[pos + 26]
        flags.append(data[pos + 5])
        pos += 27 + segments + sum(data[pos + 27:pos + 27 + segments])
    return flags


def kept_connection_request(box, path):
    """a request as the firmware sends it, on a connection it keeps open; returns (status, body) once the server
    closed the connection, and fails when the server keeps it open"""
    sock = box.connect()
    sock.settimeout(30)
    head = f"GET {path} HTTP/1.1\r\nHost: {box.host}\r\nUser-Agent: {box.user_agent}\r\n"
    sock.sendall((head + "".join(f"{k}: {v}\r\n" for k, v in box.headers.items()) + "\r\n").encode())
    data = b""
    try:
        while chunk := sock.recv(65536):
            data += chunk
    except TimeoutError:
        pytest.fail(f"the connection stayed open after {len(data)} bytes")
    finally:
        sock.close()
    raw_head, _, body = data.partition(b"\r\n\r\n")
    return int(raw_head.split(b" ")[1]), body


def test_stream_of_a_url_ends_with_an_end_of_stream_page(box, box_id, start):
    """a URL whose audio ends: the stream the box reads ends with a full block whose last page ends
    the stream, and the connection ends there, so the box ends the content there instead of waiting
    for the size it was told; a resume of that stream gets the rest of its file, without encoding
    the source again"""
    audio = io.BytesIO()
    with wave.open(audio, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(48000)
        w.writeframes(os.urandom(48000 * 2 * 3))
    fetches = []

    class Source(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            fetches.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "audio/wav")
            self.send_header("Content-Length", str(len(audio.getvalue())))
            self.end_headers()
            self.wfile.write(audio.getvalue())

        def log_message(self, *args):
            pass

    source = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Source)
    threading.Thread(target=source.serve_forever, daemon=True).start()
    set_setting("encode.ffmpeg_sweep_startup_buffer", False)
    set_setting("encode.ffmpeg_stream_buffer_ms", 0)
    sock = box.rtnl(cfw.hello(BUILD, CAPS_ALL, **start.next()), keep_open=True)
    try:
        url = f"http://127.0.0.1:{source.server_address[1]}/track.wav"
        status, text = api("POST", f"/api/cfw/remote?overlay={box_id}", {"command": "play", "url": url})
        assert status == 200, text
        ruid = json.loads(text)["ruid"].upper()
        status, body = kept_connection_request(box, f"/v1/content/{ruid}")
        assert status == 200
        assert len(body) > 4096 and len(body) % 4096 == 0
        flags = ogg_pages(body[4096:])
        assert flags[-1] & 0x04 and not any(f & 0x04 for f in flags[:-1])
        assert ogg_pages(body[-4096:])[-1] & 0x04

        status, headers, rest = box.request("GET", f"/v1/content/{ruid}", headers={"Range": "bytes=8192-"})
        assert status == 206
        assert rest == body[8192:]
        # a box without capability bit 15 would write it to its card: not told not to store it
        assert "Cache-Control" not in headers
        status, _, _ = box.request("GET", f"/v1/content/{ruid}", headers={"Range": f"bytes={len(body)}-"})
        assert status == 416
        assert len(fetches) == 1
        # kept in RAM only: no stream file in the content folder
        assert not os.path.exists(stream_file(ruid))
    finally:
        sock.close()
        source.shutdown()
        reset_setting("encode.ffmpeg_sweep_startup_buffer")
        reset_setting("encode.ffmpeg_stream_buffer_ms")


def stream_file(ruid):
    """the path of the stream file a stream tonie had in the content folder"""
    return os.path.join(SANDBOX, "data", "content", "default", ruid[:8].upper(), ruid[8:].upper() + ".stream")


def partial_request(box, path, length, headers=None):
    """a content request whose connection the box drops after length bytes of the body; returns (status, headers, body)"""
    sock = box.connect()
    sock.settimeout(30)
    head = f"GET {path} HTTP/1.1\r\nHost: {box.host}\r\nUser-Agent: {box.user_agent}\r\n"
    head += "".join(f"{k}: {v}\r\n" for k, v in {**box.headers, **(headers or {})}.items())
    sock.sendall((head + "\r\n").encode())
    data = b""
    try:
        while b"\r\n\r\n" not in data or len(data.partition(b"\r\n\r\n")[2]) < length:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    finally:
        sock.close()
    raw_head, _, body = data.partition(b"\r\n\r\n")
    lines = raw_head.decode(errors="replace").split("\r\n")
    return int(lines[0].split()[1]), dict(l.split(": ", 1) for l in lines[1:] if ": " in l), body[:length]


def test_stream_of_a_url_continues_from_ram_after_a_broken_connection(box, box_id, start):
    """a stream the remote control plays is kept in RAM only, also with encode.stream_in_ram off: a box whose
    connection broke continues where it was, from the encoder that kept running, and nothing is written to the
    content folder"""
    audio = io.BytesIO()
    with wave.open(audio, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(48000)
        w.writeframes(os.urandom(48000 * 2 * 60))

    class Source(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "audio/wav")
            self.send_header("Content-Length", str(len(audio.getvalue())))
            self.end_headers()
            try:
                self.wfile.write(audio.getvalue())
            except (BrokenPipeError, ConnectionResetError):
                pass

        def log_message(self, *args):
            pass

    source = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Source)
    threading.Thread(target=source.serve_forever, daemon=True).start()
    set_setting("encode.ffmpeg_stream_buffer_ms", 0)
    set_setting("encode.stream_in_ram", False)
    sock = box.rtnl(cfw.hello(BUILD, CAPS_ALL | CAP_RAM_STREAM, **start.next()), keep_open=True)
    try:
        url = f"http://127.0.0.1:{source.server_address[1]}/track.wav"
        status, text = api("POST", f"/api/cfw/remote?overlay={box_id}", {"command": "play", "url": url})
        assert status == 200, text
        ruid = json.loads(text)["ruid"].upper()
        status, headers, first = partial_request(box, f"/v1/content/{ruid}", 40 * 4096)
        assert status == 200 and headers.get("Cache-Control") == "no-store"
        # a box takes as much as announced: without a length it loads nothing
        assert int(headers["Content-Length"]) > 40 * 4096
        assert len(first) == 40 * 4096
        # the seconds played come from the block the box read, which is in RAM, not in a file
        args = bytes.fromhex(ruid)
        at_block_5 = struct.pack("<9I", 2, int.from_bytes(args[:4], "little"), int.from_bytes(args[4:], "little"), 0, 0, 5, 6 | (15 << 8), 0, 0)
        box.rtnl(cfw.record(cfw.FUNC_STATUS, at_block_5, **start.next()))
        wait_until(lambda: api_json("GET", f"/api/cfw/status?overlay={box_id}")[1]["status"].get("position") == 5)
        assert api_json("GET", f"/api/cfw/status?overlay={box_id}")[1]["status"]["seconds"] == pytest.approx(ogg_granule(first[4 * 4096:5 * 4096]) / 48000)
        time.sleep(1)
        status, headers, rest = partial_request(box, f"/v1/content/{ruid}", 60 * 4096, {"Range": f"bytes={36 * 4096}-"})
        assert status == 206 and headers.get("Cache-Control") == "no-store"
        assert int(headers["Content-Length"]) > 60 * 4096
        assert rest[:4 * 4096] == first[36 * 4096:]
        assert len(rest) == 60 * 4096
        flags = ogg_pages(rest)
        assert flags and not any(f & 0x04 for f in flags)
        assert not os.path.exists(stream_file(ruid))
    finally:
        sock.close()
        source.shutdown()
        reset_setting("encode.ffmpeg_stream_buffer_ms")
        reset_setting("encode.stream_in_ram")


class RecordedSource:
    """an audio URL that notes when it was fetched"""

    def __init__(self, seconds=3):
        audio = io.BytesIO()
        with wave.open(audio, "wb") as w:
            w.setnchannels(1)
            w.setsampwidth(2)
            w.setframerate(48000)
            w.writeframes(os.urandom(48000 * 2 * seconds))
        self.fetches = fetches = []
        self.fail = fail = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                fetches.append(time.monotonic())
                if fail:
                    fail.pop()
                    self.send_error(503)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "audio/wav")
                self.send_header("Content-Length", str(len(audio.getvalue())))
                self.end_headers()
                try:
                    self.wfile.write(audio.getvalue())
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/track.wav"


def report_state(box, box_id, start, state):
    box.rtnl(cfw.record(cfw.FUNC_STATUS, struct.pack("<9I", state, 0, 0, 0, 0, 0, 6 | (15 << 8), 0, 0), **start.next()))
    name = ["idle", "idleWithFigure", "playing"][state]
    wait_until(lambda: (api_json("GET", f"/api/cfw/status?overlay={box_id}")[1].get("status") or {}).get("state") == name)


def play_url(box_id, url):
    status, text = api("POST", f"/api/cfw/remote?overlay={box_id}", {"command": "play", "url": url})
    assert status == 200, text
    return json.loads(text)["ruid"].upper()


def test_stream_of_a_url_is_prepared_with_the_play_command(box, box_id, start):
    """the encoder starts with the command, not with the box's request seconds later: the request gets the whole
    stream from its start, from the one fetch, without the wait of encode.ffmpeg_stream_buffer_ms"""
    source = RecordedSource()
    set_setting("encode.ffmpeg_stream_buffer_ms", 3000)
    sock = box.rtnl(cfw.hello(BUILD, CAPS_ALL | CAP_RAM_STREAM, **start.next()), keep_open=True)
    try:
        report_state(box, box_id, start, 0)
        ruid = play_url(box_id, source.url)
        wait_until(lambda: len(source.fetches) == 1, timeout=5)
        time.sleep(1.5)
        begin = time.monotonic()
        # in lower case, as the box asks: the prepared stream has its RUID in upper case
        status, body = kept_connection_request(box, f"/v1/content/{ruid.lower()}")
        assert time.monotonic() - begin < 2.5
        assert status == 200 and len(source.fetches) == 1
        flags = ogg_pages(body[4096:])
        assert flags[0] & 0x02 and flags[-1] & 0x04
        assert ogg_granule(body[-4096:]) >= int(2.5 * 48000)
    finally:
        sock.close()
        source.server.shutdown()
        reset_setting("encode.ffmpeg_stream_buffer_ms")


def test_stream_of_a_url_is_not_prepared_while_the_box_plays(box, box_id, start):
    """a playing box refuses the command: its stream goes on"""
    source = RecordedSource()
    sock = box.rtnl(cfw.hello(BUILD, CAPS_ALL | CAP_RAM_STREAM, **start.next()), keep_open=True)
    try:
        report_state(box, box_id, start, 2)
        play_url(box_id, source.url)
        time.sleep(1.5)
        assert source.fetches == []
    finally:
        sock.close()
        source.server.shutdown()


def test_stream_the_box_never_asks_for_ends(box, box_id, start):
    """a radio plays on without an end: the encoder lets go of it 30 s after the command, long before the ring is
    full; a request after that starts it again"""
    opened, closed, stop = [], [], threading.Event()

    class Radio(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            opened.append(time.monotonic())
            self.send_response(200)
            self.send_header("Content-Type", "audio/wav")
            self.end_headers()
            header = io.BytesIO()
            with wave.open(header, "wb") as w:
                w.setnchannels(1)
                w.setsampwidth(2)
                w.setframerate(48000)
            head = header.getvalue()
            try:
                self.wfile.write(head[:4] + b"\xff" * 4 + head[8:40] + b"\xff" * 4)
                while not stop.wait(0.1):
                    self.wfile.write(os.urandom(9600))
            except (BrokenPipeError, ConnectionResetError):
                pass
            closed.append(time.monotonic())

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Radio)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    sock = box.rtnl(cfw.hello(BUILD, CAPS_ALL | CAP_RAM_STREAM, **start.next()), keep_open=True)
    try:
        report_state(box, box_id, start, 0)
        ruid = play_url(box_id, f"http://127.0.0.1:{server.server_address[1]}/radio.wav")
        wait_until(lambda: len(opened) == 1, timeout=5)
        wait_until(lambda: closed, timeout=40)
        assert 25 < closed[0] - opened[0] < 38
        threading.Timer(3, stop.set).start()
        status, body = kept_connection_request(box, f"/v1/content/{ruid.lower()}")
        assert status == 200 and len(opened) == 2
        assert ogg_pages(body[4096:])[0] & 0x02
    finally:
        stop.set()
        sock.close()
        server.shutdown()


def test_stream_prepared_in_vain_starts_again_with_the_request(box, box_id, start):
    """a source that failed when the command came, and a command the box was told to stop: the request of the box
    still gets the whole stream"""
    set_setting("encode.ffmpeg_stream_buffer_ms", 0)
    sock = box.rtnl(cfw.hello(BUILD, CAPS_ALL | CAP_RAM_STREAM, **start.next()), keep_open=True)
    source = RecordedSource()
    try:
        report_state(box, box_id, start, 0)
        source.fail.append(True)
        ruid = play_url(box_id, source.url)
        wait_until(lambda: len(source.fetches) == 1, timeout=5)
        time.sleep(1)
        status, body = kept_connection_request(box, f"/v1/content/{ruid}")
        assert status == 200 and len(source.fetches) == 2
        assert ogg_granule(body[-4096:]) >= int(2.5 * 48000)

        ruid = play_url(box_id, source.url)
        wait_until(lambda: len(source.fetches) == 3, timeout=5)
        assert api("POST", f"/api/cfw/remote?overlay={box_id}", {"command": "stop"})[0] == 200
        status, body = kept_connection_request(box, f"/v1/content/{ruid}")
        assert status == 200 and len(source.fetches) == 4
        assert ogg_granule(body[-4096:]) >= int(2.5 * 48000)
    finally:
        sock.close()
        source.server.shutdown()
        reset_setting("encode.ffmpeg_stream_buffer_ms")


def test_box_reports_whether_it_plays_streams_from_ram(box, box_id, start):
    """a box with capability bit 15 plays content answered with no-store from RAM only: the status and the box
    list say so, for a box without the bit not, nor for a box whose CFW is switched off"""
    for caps, expected in ((CAPS_ALL, False), (CAPS_ALL | CAP_RAM_STREAM, True)):
        box.rtnl(cfw.hello(BUILD, caps, **start.next()))
        wait_until(lambda: api_json("GET", f"/api/cfw/status?overlay={box_id}")[1].get("capabilities") == caps)
        assert api_json("GET", f"/api/cfw/status?overlay={box_id}")[1]["ramStream"] is expected
        entry = next(b for b in api_json("GET", "/api/cfw/boxes")[1]["boxes"] if b["id"] == box_id)
        assert entry["ramStream"] is expected
    set_setting("cfw.enabled", False, overlay=box_id)
    try:
        assert api_json("GET", f"/api/cfw/status?overlay={box_id}")[1]["ramStream"] is False
        entry = next(b for b in api_json("GET", "/api/cfw/boxes")[1]["boxes"] if b["id"] == box_id)
        assert entry["ramStream"] is False
    finally:
        reset_setting("cfw.enabled", overlay=box_id)


def test_stream_of_a_url_keeps_its_start_with_the_sweep_on(box, box_id, start):
    """the source of a URL the remote control plays sends its start at once, as Music Assistant does: with
    the sweep of a webradio's prebuffer on, that start is still in the stream"""
    audio = io.BytesIO()
    with wave.open(audio, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(48000)
        w.writeframes(os.urandom(48000 * 2 * 3))

    class Source(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "audio/wav")
            self.send_header("Content-Length", str(len(audio.getvalue())))
            self.end_headers()
            self.wfile.write(audio.getvalue())

        def log_message(self, *args):
            pass

    source = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Source)
    threading.Thread(target=source.serve_forever, daemon=True).start()
    set_setting("encode.ffmpeg_sweep_startup_buffer", True)
    set_setting("encode.ffmpeg_stream_buffer_ms", 0)
    sock = box.rtnl(cfw.hello(BUILD, CAPS_ALL, **start.next()), keep_open=True)
    try:
        url = f"http://127.0.0.1:{source.server_address[1]}/track.wav"
        status, text = api("POST", f"/api/cfw/remote?overlay={box_id}", {"command": "play", "url": url})
        assert status == 200, text
        ruid = json.loads(text)["ruid"].upper()
        status, body = kept_connection_request(box, f"/v1/content/{ruid}")
        assert status == 200
        last = body[-4096:]
        pos = 0
        while last.find(b"OggS", pos + 1) != -1:
            pos = last.find(b"OggS", pos + 1)
        granule = struct.unpack("<q", last[pos + 6:pos + 14])[0]
        assert granule >= int(2.5 * 48000), granule
    finally:
        sock.close()
        source.shutdown()
        reset_setting("encode.ffmpeg_sweep_startup_buffer")
        reset_setting("encode.ffmpeg_stream_buffer_ms")


def test_purge_deletes_stream_tonies_no_box_played_last(box, box_id, start):
    """the purge deletes a stream tonie whose deletion at the next play was missed, an empty leftover, and the
    virtual tonies of library files that are gone or have another audio id; the stream tonie the box played
    last, one younger than an hour and the tonie of a library file as it is stay"""
    content = os.path.join(SANDBOX, "data", "content", "default")

    def entry(ruid, source):
        folder = os.path.join(content, ruid[:8].upper())
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, ruid[8:].upper() + ".json"), "w") as f:
            json.dump({"source": source, "live": True, "nocloud": True, "hide": True}, f)
        with open(os.path.join(folder, ruid[8:].upper()), "wb") as f:
            f.write(b"\0")
        return folder

    taf = os.path.join(SANDBOX, "data", "library", "__purge.taf")
    os.makedirs(os.path.dirname(taf), exist_ok=True)
    with open(os.path.join(os.path.dirname(__file__), "..", "..", "contrib", "data", "www", "cfw", "event-notice-en.taf"), "rb") as f, open(taf, "wb") as w:
        w.write(f.read())
    sock = box.rtnl(cfw.hello(BUILD, CAPS_ALL, **start.next()), keep_open=True)
    try:
        status, text = api("POST", f"/api/cfw/remote?overlay={box_id}", {"command": "play", "url": "http://127.0.0.1:9/now.mp3"})
        assert status == 200, text
        current = json.loads(text)["ruid"].lower()
        status, text = api("POST", f"/api/cfw/remote?overlay={box_id}", {"command": "play", "file": "__purge.taf"})
        assert status == 200, text
        library = os.path.join(content, json.loads(text)["ruid"][:8].upper())
    finally:
        sock.close()
    orphan = entry("60000001" + "76697274", "http://127.0.0.1:9/earlier.mp3")
    empty = entry("60000002" + "76697274", "")
    gone = entry("60000003" + "76697274", "lib://somewhere.taf")
    changed = entry(f"{int(os.path.basename(library), 16) - 1:08x}" + "76697274", "lib://__purge.taf")
    young = entry(f"{int(time.time()) + 600:08x}" + "76697274", "http://127.0.0.1:9/young.mp3")
    try:
        status, text = api("POST", "/api/cfw/purge")
        assert status == 200, text
        # the library tonie of test_virtual_tonie_plays_library_content, whose file is gone, may count too
        assert json.loads(text)["stream"] == 2 and json.loads(text)["library"] >= 2
        assert not os.path.exists(orphan) and not os.path.exists(empty)
        assert not os.path.exists(gone) and not os.path.exists(changed)
        assert os.path.exists(library) and os.path.exists(young)
        assert os.path.exists(os.path.join(content, current[:8].upper(), current[8:].upper() + ".json"))
    finally:
        os.remove(taf)
        for folder in (library, young):
            for name in os.listdir(folder):
                os.remove(os.path.join(folder, name))
            os.rmdir(folder)


def test_battery_report_shown_and_logged(box, box_id, start):
    later = start.next()
    later["uptime"] += 120000
    box.rtnl(cfw.record(cfw.FUNC_BATTERY, cfw.battery(3712, station=True, reason=0, adc=920), **start.next()),
             cfw.record(cfw.FUNC_BATTERY, cfw.battery(3720, low=True, state=2, step=6, adc=905), **later))

    def battery():
        entry = next(b for b in api_json("GET", "/api/cfw/boxes")[1]["boxes"] if b["id"] == box_id)
        return entry.get("battery")

    wait_until(lambda: battery() is not None and battery()["mv"] == 3720)
    assert battery()["low"] is True and battery()["station"] is False and battery()["reason"] == 1
    status, text = api("GET", f"/api/cfw/battery?overlay={box_id}")
    assert status == 200, text
    lines = text.strip().split("\n")
    assert lines[0].startswith("time,mv,station,low,critical,implausible,reason,state,step")
    assert lines[1].split(",")[1:7] == ["3712", "1", "0", "0", "0", "0"] and lines[1].split(",")[10] == "920"
    assert lines[2].split(",")[1:10] == ["3720", "0", "1", "0", "0", "1", "2", "6", "0"]
    # the charge: none on the charger; the first report off it gives the charge of its voltage,
    # 3720 mV is 12 % on the default curve
    assert battery()["percent"] == 12 and battery()["learned"] is False and "remainingMin" not in battery()
    sandbox = os.environ.get("TC_SANDBOX")
    if sandbox:
        model = json.load(open(os.path.join(sandbox, "config", "cfw", "battery", f"{box_id}.model.json")))
        assert model["version"] == 5 and model["cycle"]["active"] is True and model["last"]["station"] is False
        # the last report is kept with the box state: shown again after a restart
        state = json.load(open(os.path.join(sandbox, "config", "cfw", "boxes", f"{box_id}.json")))
        assert state["battery"][0] == 3720 and state["batteryResult"]["percent"] == 12


def test_tag_record_names_the_tonie(box, box_id, start):
    """record 8627 of a placed figure: the UID halves as teddyCloud reads them; a low half from 0x80000000 on
    (here 0xFEEDBEEF) must not spoil the high half"""
    box.rtnl(cfw.record(8627, cfw.tag_valid("E0040350FEEDBEEF"), group=15, **start.next()))
    wait_until(lambda: api("GET", f"/api/settings/get/internal.last_ruid?overlay={box_id}")[1] == "efbeedfe500304e0")


def test_firmware_upload_checks_the_image():
    status, result = upload(cfw.slot_image(BUILD + 10, family=b"XXXX"), "beta")
    assert status == 400 and "CFW1" in result["message"]
    broken = bytearray(cfw.slot_image(BUILD + 10))
    broken[5] ^= 1
    assert upload(bytes(broken), "beta")[0] == 400
    status, result = upload(cfw.slot_image(BUILD + 10, code_size=213000), "beta")
    assert status == 400 and "212992" in result["message"]  # the limit of a CC3200 slot image
    status, result = upload(cfw.slot_image(BUILD + 10, code_size=200000), "beta")
    assert status == 200, result
    assert result["image"]["build"] == BUILD + 10 and result["image"]["version"] == "CFW_0.2.0" and result["image"]["channel"] == "beta"


def test_update_manual_and_automatic(box, box_id):
    release = cfw.slot_image(BUILD + 20)
    beta = cfw.slot_image(BUILD + 30)
    assert upload(release, "release")[0] == 200
    assert upload(beta, "beta")[0] == 200
    try:
        # manual (the default): nothing without an assignment
        assert ota(box, BUILD)[0] == 304
        assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": BUILD + 20})[0] == 200
        status, _, body = ota(box, BUILD)
        assert status == 200 and body == release
        assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": 0})[0] == 200

        # automatic: the newest image of the channel or of a more stable one
        set_setting("cfw.update.mode", 1, box_id)
        set_setting("cfw.update.channel", 2, box_id)
        assert ota(box, BUILD)[2] == beta
        set_setting("cfw.update.channel", 1, box_id)
        assert ota(box, BUILD)[2] == release
    finally:
        api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": 0})


def test_rolled_back_image_is_not_offered_again(box, box_id, start):
    try:
        # the release image BUILD + 20 was offered last; it starts, then the box runs the old build again
        assert ota(box, BUILD + 20)[0] == 304
        assert ota(box, BUILD)[0] == 304
        entry = box_entry(box)
        assert entry["rolledBackBuild"] == BUILD + 20 and entry["rolledBackReason"] == "left"
        assert entry["rolledBackTime"] > 0

        # an offered image that never runs counts as rolled back after three starts
        image = cfw.slot_image(BUILD + 40)
        assert upload(image, "release")[0] == 200
        for _ in range(3):
            assert ota(box, BUILD)[2] == image
        assert ota(box, BUILD)[0] == 304
        entry = box_entry(box)
        assert entry["rolledBackBuild"] == BUILD + 40 and entry["rolledBackReason"] == "attempts"

        # a build newer than the offered one is no rollback and ends the one shown
        newer = cfw.slot_image(BUILD + 45)
        assert upload(newer, "release")[0] == 200
        assert ota(box, BUILD)[2] == newer
        assert ota(box, BUILD + 47)[0] == 304
        entry = box_entry(box)
        assert entry["rolledBackBuild"] == 0 and entry["lastOfferedBuild"] == 0
        assert entry["rolledBackReason"] == "" and entry["rolledBackTime"] == 0

        # an older image assigned by hand that does not stay counts as rolled back after three starts as well
        older = cfw.slot_image(BUILD - 10)
        assert upload(older, "alpha")[0] == 200
        assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": BUILD - 10})[0] == 200
        for _ in range(3):
            assert ota(box, BUILD)[2] == older
        assert ota(box, BUILD)[0] == 304
        assert box_entry(box)["rolledBackBuild"] == BUILD - 10
        status, text = api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": BUILD - 10})
        assert status == 200 and "rolled this image back" in text, text

        # a rollback the box reports in its hello: the bootloader went back after a failed trial start
        box.rtnl(cfw.hello(BUILD, CAPS_ALL, result=2, rolled_back=BUILD + 37, **start.next()))
        entry = box_entry(box)
        assert entry["rolledBackBuild"] == BUILD + 37 and entry["rolledBackReason"] == "box"
    finally:
        api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": 0})
        reset_setting("cfw.update.mode", box_id)
        reset_setting("cfw.update.channel", box_id)


def test_failed_downgrade_in_the_hello_counts_as_rolled_back(box, start):
    box.rtnl(cfw.hello(BUILD, CAPS_ALL, result=2, rolled_back=BUILD - 5, **start.next()))
    wait_until(lambda: box_entry(box)["rolledBackBuild"] == BUILD - 5)


def test_rolled_back_build_of_an_earlier_update_is_not_shown_again(box, start):
    box.rtnl(cfw.hello(BUILD, CAPS_ALL, result=2, rolled_back=BUILD - 6, **start.next()))
    wait_until(lambda: box_entry(box)["rolledBackBuild"] == BUILD - 6)
    box.rtnl(cfw.hello(BUILD, CAPS_ALL, result=1, rolled_back=BUILD - 6, **start.next()))
    wait_until(lambda: box_entry(box)["updateResult"] == 1)
    assert box_entry(box)["rolledBackBuild"] == 0


def test_rollback_reported_with_the_update_check(box, box_id):
    image = cfw.slot_image(BUILD + 80)
    assert upload(image, "alpha")[0] == 200
    try:
        assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": BUILD + 80})[0] == 200
        assert ota(box, BUILD)[2] == image
        # its trial start failed; the next start reports it on item 3, before any hello
        assert ota(box, BUILD, rolled_back=BUILD + 80)[0] == 304
        assert box_entry(box)["rolledBackBuild"] == BUILD + 80
        assert ota(box, BUILD)[0] == 304
    finally:
        api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": 0})


def test_cfw_gets_no_items_4_to_6():
    """the CFW cannot install them; an offer would end its update check before item 3"""
    folder = Path(SANDBOX) / "data" / "firmware" / "ota" / "cc3200" / "4"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "2000000000_servicepack.bin").write_bytes(b"servicepack")
    set_setting("cloud.localOta", True)
    cfw_box = Box("deadbeefcf07", SANDBOX, BASE.hostname, HTTPS_API_PORT, user_agent=CFW_AGENT, headers={"X-CFW-Build": str(BUILD)})
    original = Box("deadbeefcf08", SANDBOX, BASE.hostname, HTTPS_API_PORT, user_agent=CFW_AGENT)
    try:
        assert original.request("GET", "/v1/ota/4?cv=1")[0] == 200
        for item in (4, 5, 6):
            assert cfw_box.request("GET", f"/v1/ota/{item}?cv=1")[0] == 304
    finally:
        reset_setting("cloud.localOta")
        cfw_box.close()
        original.close()


def test_image_without_a_platform_in_its_metadata_is_for_the_cc3200(box_id):
    build = BUILD + 70
    assert upload(cfw.slot_image(build), "alpha")[0] == 200
    meta = Path(SANDBOX) / "data" / "firmware" / "cfw" / f"{build}.json"
    data = json.loads(meta.read_text())
    del data["platform"]
    meta.write_text(json.dumps(data))
    try:
        assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": build})[0] == 200
    finally:
        api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": 0})
        api("POST", "/api/cfw/firmware/delete", {"build": build, "platform": "cc3200"})


def test_update_checks_asked_for_are_no_starts(box, box_id, start):
    # "check now" three times while the box can not install (no free slot): the image stays on offer
    image = cfw.slot_image(BUILD + 60)
    assert upload(image, "release")[0] == 200
    sock = box.rtnl(cfw.hello(BUILD, CAPS_ALL, **start.next()), keep_open=True)
    try:
        wait_until(lambda: box_entry(box)["helloValid"])
        assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": BUILD + 60})[0] == 200
        for _ in range(3):
            assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"now": True})[0] == 200
            assert ota(box, BUILD)[2] == image
        assert ota(box, BUILD)[2] == image
        assert box_entry(box)["rolledBackBuild"] != BUILD + 60
    finally:
        sock.close()
        api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": 0})


def test_original_firmware_box_is_not_offered_an_image(box, box_id):
    other = Box("deadbeefcf02", SANDBOX, BASE.hostname, HTTPS_API_PORT, user_agent=f"TB/{ORIGINAL_BUILD} SP/1 HW/16")
    try:
        assert other.request("GET", "/v1/time")[0] == 200
        assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": BUILD + 30})[0] == 200
        assert api("POST", "/api/cfw/deliver?overlay=deadbeefcf02", {"build": BUILD + 30})[0] == 200
        assert ota(other, ORIGINAL_BUILD)[0] == 304
        # the CFW box gets the image assigned the same way
        assert ota(box, BUILD)[0] == 200
    finally:
        api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": 0})
        api("POST", "/api/cfw/deliver?overlay=deadbeefcf02", {"build": 0})
        other.close()


def test_switched_off_behaves_like_upstream(box, box_id):
    assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": BUILD + 30})[0] == 200
    assert ota(box, BUILD)[0] == 200
    set_setting("cfw.enabled", False)
    other = Box("deadbeefcf05", SANDBOX, BASE.hostname, HTTPS_API_PORT, user_agent=CFW_AGENT, headers={"X-CFW-Build": str(BUILD)})
    try:
        fields = {field for field, _ in freshness(box)}
        assert 101 not in fields and 100 not in fields and {3, 7} <= fields
        assert ota(box, BUILD)[0] == 304
        # the API is gone and a new box leaves no CFW state behind
        assert api("GET", "/api/cfw/boxes")[0] == 404
        assert api("POST", "/api/cfw/deliver?overlay=deadbeefcf05", {"build": 0})[0] == 404
        assert upload(cfw.slot_image(BUILD + 99), "beta")[0] == 404
        assert other.request("GET", "/v1/time")[0] == 200
        assert 101 not in {field for field, _ in freshness(other)}
        boxes = Path(SANDBOX) / "config" / "cfw" / "boxes"
        assert not any("deadbeefcf05" in path.name.lower() for path in boxes.glob("*.json"))
    finally:
        other.close()
        set_setting("cfw.enabled", True)
        api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": 0})


def test_card_build_unknown_to_the_server_gets_the_assigned_image(box, box_id):
    # a build written to the card: not in the library, not yet in a hello, as the update check comes first
    assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": BUILD + 30})[0] == 200
    try:
        status, _, body = ota(box, BUILD + 7)
        assert status == 200 and int.from_bytes(body[-176 + 8 : -176 + 12], "little") == BUILD + 30
    finally:
        api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": 0})


def test_event_tag_serves_no_content(box, box_id, start):
    """an event tag keeps its source but plays no content: the CFW box gets none, a box without the CFW gets
    the notice, and every freshness check marks it, so a cached content is not played"""
    ruid, uid = "0A0B0C0D500304E0", 0xE00403500D0C0B0A
    notice = os.path.join(SANDBOX, "data", "www", "cfw", "event-notice-en.taf")
    os.makedirs(os.path.dirname(notice), exist_ok=True)
    with open(os.path.join(os.path.dirname(__file__), "..", "..", "contrib", "data", "www", "cfw", "event-notice-en.taf"), "rb") as f:
        expected = f.read()
    with open(notice, "wb") as f:
        f.write(expected)
    other = Box("deadbeefcf04", SANDBOX, BASE.hostname, HTTPS_API_PORT, user_agent=f"TB/{ORIGINAL_BUILD} SP/1 HW/16")
    event = {"actions": [{"action": 1, "mode": 0, "value": 3}]}
    try:
        assert other.request("GET", "/v1/time")[0] == 200
        set_setting("cfw.event_notice_language", 1)
        assert api("POST", f"/api/cfw/tag?ruid={ruid}", {"kind": "event", "event": event})[0] == 200
        status, _, body = other.request("GET", f"/v1/content/{ruid}")
        assert status == 200 and body == expected
        box.rtnl(cfw.hello(BUILD, CAPS_ALL, **start.next()))
        assert box.request("GET", f"/v1/content/{ruid}")[0] == 404
        status, _, answer = other.request("POST", "/v1/freshness-check", cfw.freshness_request(uid, 0x6AB13B80))
        assert status == 200 and (1, struct.pack("<Q", uid)) in cfw.fields(answer)
        tag = api_json("GET", f"/api/getTagIndex")[1]["tags"]
        entry = next(t for t in tag if t["ruid"].upper() == ruid)
        assert entry["cfwEvent"] is True and entry["sourceInfo"]["picture"] == "/img_cfw_event.png"
    finally:
        api("POST", f"/api/cfw/tag?ruid={ruid}", {"kind": "none"})
        reset_setting("cfw.event_notice_language")
        other.close()


def test_setup_page_as_item_7(box):
    page = b"<html>x</html"
    path = os.path.join(SANDBOX, "data", "firmware", "cfw", "default.htm")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(page)
    try:
        status, _, body = box.request("GET", "/v1/ota/7?cv=0")
        assert status == 200 and body == page
        assert box.request("GET", "/v1/ota/7?cv=913657113")[0] == 304  # the box has this page
        # without X-CFW-Build it is a request of the original firmware: not answered with the page
        original = Box(box.mac, SANDBOX, BASE.hostname, HTTPS_API_PORT, user_agent=CFW_AGENT)
        try:
            status, _, body = original.request("GET", "/v1/ota/7?cv=0")
            assert body != page
        finally:
            original.close()
        set_setting("cfw.setup_page_update", False)
        assert box.request("GET", "/v1/ota/7?cv=0")[0] == 304
    finally:
        reset_setting("cfw.setup_page_update")
        os.remove(path)


def test_settings_index():
    options = api_json("GET", "/api/settings/getIndex?nolevel=true")[1]["options"]
    led = next(o for o in options if o["ID"] == "toniebox.led")
    assert led["values"] == [{"value": 0, "label": "On"}, {"value": 1, "label": "Off"}, {"value": 2, "label": "Dimmed"},
                             {"value": 5, "label": "Off permanently"}, {"value": 6, "label": "Dimmed permanently"}]
    # group titles only on request: older web UIs do not know them
    assert not any(o["type"] == "desc" for o in options)
    grouped = api_json("GET", "/api/settings/getIndex?nolevel=true&groups=true")[1]["options"]
    group = next(o for o in grouped if o["ID"] == "cfw.box")
    assert group["type"] == "desc" and group["label"] == "Custom firmware functions"


def test_text_setting_can_be_emptied():
    try:
        set_setting("cfw.firmware.github_repo", "owner/name")
        set_setting("cfw.firmware.github_repo", "")
        assert setting_value("cfw.firmware.github_repo") == ""
        # an empty number is no value
        assert api("POST", "/api/settings/set/cfw.box.speaker_limit", "") == (400, "invalid value")
        assert setting_value("cfw.box.speaker_limit") == "9"
    finally:
        reset_setting("cfw.firmware.github_repo")


def test_github_needs_a_repository():
    status, result = api_json("POST", "/api/cfw/firmware/github")
    assert status == 502 and "repository" in result["message"]


def test_cloud_gets_the_user_agent_of_the_original_firmware(box, box_id, start):
    """the CFW box itself sends the User-Agent of the original firmware,
    which teddyCloud passes on unchanged; its X-CFW-Build header stays with teddyCloud"""
    send_hello(box, start)
    cloud = FakeCloud(SANDBOX)
    try:
        set_setting("cloud.remote_hostname", "localhost")
        set_setting("cloud.remote_port", cloud.port)
        set_setting("cloud.enabled", True)
        freshness(box)
        wait_until(lambda: any(path == "/v1/freshness-check" for _, path, _, _ in cloud.requests))
        headers = next(h for _, path, h, _ in cloud.requests if path == "/v1/freshness-check")
        assert headers["User-Agent"] == CFW_AGENT
        assert not any(name.lower() == "x-cfw-build" for name in headers)
    finally:
        set_setting("cloud.enabled", False)
        for name in ("cloud.remote_hostname", "cloud.remote_port"):
            reset_setting(name)
        cloud.close()


def test_original_firmware_3_4_is_not_the_cfw(box, box_id, start):
    """the same User-Agent without X-CFW-Build is the original firmware 3.4.0: no image for it, also when one is
    assigned (a box that fell back to the original firmware must not install the CFW from flash)"""
    original = Box(box.mac, SANDBOX, BASE.hostname, HTTPS_API_PORT, user_agent=CFW_AGENT)
    assert upload(cfw.slot_image(BUILD + 33), "alpha")[0] == 200  # one no earlier test offered (not rolled back)
    assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": BUILD + 33})[0] == 200
    try:
        assert original.request("GET", "/v1/time")[0] == 200
        entry = box_entry(box)
        assert not entry["isCfw"] and entry["version"] == OFW_BUILD
        assert ota(original, OFW_BUILD)[0] == 304
        status, _, body = ota(box, BUILD)
        assert status == 200 and int.from_bytes(body[-176 + 8 : -176 + 12], "little") == BUILD + 33
        assert box_entry(box)["isCfw"]
    finally:
        api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": 0})
        original.close()
    send_hello(box, start)


def test_original_firmware_start_is_recognised(box, box_id, start):
    original = Box(box.mac, SANDBOX, BASE.hostname, HTTPS_API_PORT, user_agent=f"TB/{ORIGINAL_BUILD} SP/1 HW/16")
    try:
        assert original.request("GET", "/v1/time")[0] == 200
        wait_until(lambda: not box_entry(box)["isCfw"])
        assert box_entry(box)["version"] == ORIGINAL_BUILD
    finally:
        original.close()
    send_hello(box, start)
    assert box_entry(box)["isCfw"]


def test_only_the_header_tells_the_cfw(box, box_id, start):
    """only X-CFW-Build tells that a request comes from the CFW; without it the request is the
    original firmware's, even with a build the box reported in a hello as the CFW's"""
    box.rtnl(cfw.hello(BUILD + 3, CAPS_ALL, **start.next()))
    wait_until(lambda: box_entry(box)["version"] == BUILD + 3)
    plain = Box(box.mac, SANDBOX, BASE.hostname, HTTPS_API_PORT, user_agent=f"TB/{BUILD + 3} SP/1 HW/16")
    assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": BUILD + 30})[0] == 200
    try:
        assert plain.request("GET", "/v1/time")[0] == 200
        entry = box_entry(box)
        assert not entry["isCfw"] and entry["version"] == BUILD + 3
        assert ota(plain, BUILD + 3)[0] == 304
    finally:
        api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": 0})
        plain.close()
    send_hello(box, start)
    assert box_entry(box)["isCfw"]


ESP32_OFW_AGENT = "toniebox-esp32-eu/v5.233.0"


def test_esp32_image_upload():
    status, result = upload(cfw.esp32_image(BUILD + 50, digest_text=False), "beta")
    assert status == 200, result
    assert result["image"]["build"] == BUILD + 50 and result["image"]["platform"] == "esp32" and result["image"]["version"] == "CFW_0.3.0"
    # an image without build date and time is refused
    undated = bytearray(cfw.esp32_image(BUILD + 53, digest_text=False))
    undated[32 + 80: 32 + 112] = bytes(32)
    status, result = upload(cfw.esp32_fix(bytes(undated)), "beta")
    assert status == 400 and "date and time" in result["message"]
    # the original firmware's project: kept as the original firmware, outside the channels
    status, result = upload(cfw.esp32_image(BUILD + 51, project=b"toniebox-esp32-eu"), "beta")
    assert status == 200 and result["image"]["original"] and result["image"]["channel"] == "none"
    # edit and delete name the platform of the image
    assert api("POST", "/api/cfw/firmware/delete", {"build": result["image"]["build"]})[0] == 404
    assert api("POST", "/api/cfw/firmware/delete", {"build": result["image"]["build"], "platform": "esp32"})[0] == 200
    broken = bytearray(cfw.esp32_image(BUILD + 51))
    broken[100] ^= 1
    assert upload(bytes(broken), "beta")[0] == 400


def test_esp32_install_through_the_original_firmware():
    """the image assigned to an ESP32 box with the original firmware, at most three times, with the
    server the box asked in its server block"""
    esp = Box("deadbeefe301", SANDBOX, BASE.hostname, HTTPS_API_PORT, user_agent=ESP32_OFW_AGENT)
    try:
        assert esp.request("GET", "/v1/time")[0] == 200
        entry = box_entry(esp)
        assert entry["platform"] == "esp32" and not entry["isCfw"]
        # an image of the other platform is not one the box can take
        assert upload(cfw.slot_image(BUILD + 35), "beta")[0] == 200
        assert api("POST", f"/api/cfw/deliver?overlay={entry['id']}", {"build": BUILD + 35})[0] == 404
        assert api("POST", f"/api/cfw/deliver?overlay={entry['id']}", {"build": BUILD + 50})[0] == 200
        status, _, body = ota(esp, 1701777214)
        assert status == 200
        image, text = body[:-64], body[-64:]
        assert hashlib.sha256(image).hexdigest().encode() == text
        # Host without a port: the box reached the server on 443, whatever port it listens on inside
        assert cfw.esp32_server_block(body) == (BASE.hostname, 443)
        assert hashlib.sha256(image[:-32]).digest() == image[-32:]
        assert box_entry(esp)["esp32Delivered"] == BUILD + 50
        # the box asks again (the download broke off or the image did not stay): twice more, then the build
        # counts as rolled back and the box gets nothing
        assert ota(esp, 1701777214)[0] == 200
        assert ota(esp, 1701777214)[0] == 200
        assert ota(esp, 1701777214)[0] == 304
        assert box_entry(esp)["rolledBackBuild"] == BUILD + 50
        # assigned again: delivered again
        assert api("POST", f"/api/cfw/deliver?overlay={entry['id']}", {"build": BUILD + 50})[0] == 200
        set_setting("cfw.update.allow_rolled_back", True, entry["id"])
        assert ota(esp, 1701777214)[0] == 200
    finally:
        api("POST", "/api/cfw/deliver?overlay=deadbeefe301", {"build": 0})
        reset_setting("cfw.update.allow_rolled_back", "deadbeefe301")
        esp.close()


def test_esp32_image_for_the_setup_in_the_browser():
    """an ESP32 image as it goes into an app slot, with the server block the web UI asks for"""
    status, body = api_bytes("GET", f"/api/cfw/firmware/esp32Image?build={BUILD + 50}&host=tc.local:8443")
    assert status == 200 and cfw.esp32_server_block(body) == ("tc.local", 8443)
    assert hashlib.sha256(body[:-32]).digest() == body[-32:]
    assert api_bytes("GET", f"/api/cfw/firmware/esp32Image?build={BUILD + 50}&host=prod.de0.tonies.de")[0] == 404
    assert api_bytes("GET", f"/api/cfw/firmware/esp32Image?build={BUILD + 35}&host=tc.local")[0] == 404


def test_esp32_platform_survives_a_settings_reload():
    """the platform of an ESP32 box that has not asked since the settings were written and reloaded (which
    resets the platform taken from the User-Agent) stays ESP32: its images stay assignable"""
    esp = Box("deadbeefe303", SANDBOX, BASE.hostname, HTTPS_API_PORT, user_agent=ESP32_OFW_AGENT)
    try:
        assert esp.request("GET", "/v1/time")[0] == 200
        assert box_entry(esp)["platform"] == "esp32"
        set_setting("cfw.update.allow_rolled_back", True, "deadbeefe303")
        assert box_entry(esp)["platform"] == "esp32"
        assert upload(cfw.esp32_image(BUILD + 54, digest_text=False), "beta")[0] == 200
        assert api("POST", "/api/cfw/deliver?overlay=deadbeefe303", {"build": BUILD + 54})[0] == 200
    finally:
        api("POST", "/api/cfw/deliver?overlay=deadbeefe303", {"build": 0})
        reset_setting("cfw.update.allow_rolled_back", "deadbeefe303")
        esp.close()


def test_esp32_cfw_box_gets_only_esp32_images():
    esp = Box("deadbeefe302", SANDBOX, BASE.hostname, HTTPS_API_PORT, user_agent=ESP32_OFW_AGENT, headers={"X-CFW-Build": str(BUILD + 50)})
    try:
        assert esp.request("GET", "/v1/time")[0] == 200
        box_entry(esp)  # the new box's overlay is written and loaded again before its settings change
        newer = cfw.esp32_image(BUILD + 60)
        assert upload(newer, "release")[0] == 200
        set_setting("cfw.update.mode", 1, "deadbeefe302")
        set_setting("cfw.update.channel", 3, "deadbeefe302")
        status, _, body = ota(esp, BUILD + 50)
        assert status == 200 and body == newer
    finally:
        reset_setting("cfw.update.mode", "deadbeefe302")
        reset_setting("cfw.update.channel", "deadbeefe302")
        esp.close()


def test_esp32_cfw_with_the_original_user_agent():
    """the ESP32 CFW sends the User-Agent of its original firmware and its build in X-CFW-Build: it is the CFW
    and gets CFW images, not the installation for the original firmware; the same User-Agent without the header is
    the original firmware"""
    mac = "deadbeefe305"
    esp = Box(mac, SANDBOX, BASE.hostname, HTTPS_API_PORT, user_agent=ESP32_OFW_AGENT, headers={"X-CFW-Build": str(BUILD + 50)})
    ofw = Box(mac, SANDBOX, BASE.hostname, HTTPS_API_PORT, user_agent=ESP32_OFW_AGENT)
    try:
        assert esp.request("GET", "/v1/time")[0] == 200
        entry = box_entry(esp)
        assert entry["isCfw"] and entry["version"] == BUILD + 50
        newer = cfw.esp32_image(BUILD + 70)
        assert upload(newer, "release")[0] == 200
        set_setting("cfw.update.mode", 1, mac)
        set_setting("cfw.update.channel", 3, mac)
        status, _, body = ota(esp, BUILD + 50)
        assert status == 200 and body == newer
        assert ofw.request("GET", "/v1/time")[0] == 200
        assert not box_entry(esp)["isCfw"]
    finally:
        reset_setting("cfw.update.mode", mac)
        reset_setting("cfw.update.channel", mac)
        esp.close()
        ofw.close()


def original_esp32_build(image):
    """the key of an original image in the library: from the SHA-256 of the image as uploaded (before the
    patches, so another upload of it with other patches replaces it), below every CFW build number"""
    return 1 + int.from_bytes(hashlib.sha256(image[:-32]).digest()[:4], "little") % 1000000000


def test_esp32_original_firmware_upload_with_patches():
    """the original firmware of the ESP32 box from a flash dump (the slot with the highest version),
    with teddyCloud's host patch, kept out of the channels"""
    older = cfw.esp32_original_image(version=b"v5.99.9", code_size=3000)
    newest = cfw.esp32_original_image()
    dump = cfw.esp32_flash_dump([older, cfw.esp32_image(BUILD + 50, digest_text=False), newest])
    # a host longer than the shortest vendor host would overwrite what follows
    status, result = upload_query(dump, "hostname=203.0.113.123")
    assert status == 400 and "at most 12" in result["message"]
    # patches are for the original firmware only
    assert upload_query(cfw.esp32_image(BUILD + 52, digest_text=False), "hostname=tc.local")[0] == 400
    # the port patch needs the connect function of a real original image
    assert upload_query(newest, "port=8443")[0] == 400
    status, result = upload_query(dump, "hostname=tc.local&channel=release")
    assert status == 200, result
    image = result["image"]
    build = image["build"]
    assert build < 1000000001 and image["original"] and image["platform"] == "esp32"
    assert image["version"] == "v5.233.1" and image["channel"] == "none" and image["patches"] == "host tc.local (2 times)"
    # the stored body: patched, checksum, hash and digest text right
    status, data = api_json("GET", "/api/cfw/firmware")
    assert any(entry["build"] == build and entry["original"] for entry in data["images"])
    path = Path(SANDBOX) / "data" / "firmware" / "cfw" / f"esp32-{build}.bin"
    body = path.read_bytes()
    stored, text = body[:-64], body[-64:]
    assert hashlib.sha256(stored).hexdigest().encode() == text
    assert hashlib.sha256(stored[:-32]).digest() == stored[-32:]
    assert build == original_esp32_build(newest)
    assert b"https://tc.local\x00" in stored and b"\x00tc.local\x00\x00\x00\x00\x00" in stored and b"tbs.toys" not in stored
    # the edit keeps it out of the channels
    assert api("POST", "/api/cfw/firmware/edit", {"build": build, "platform": "esp32", "channel": "release", "notes": "back"})[0] == 200
    assert next(entry for entry in api_json("GET", "/api/cfw/firmware")[1]["images"] if entry["build"] == build)["channel"] == "none"


def test_esp32_return_to_the_original_firmware():
    """the original image assigned to an ESP32 box with the custom firmware is delivered as item 3,
    never automatically; when the box asks as the original firmware afterwards, the assignment goes"""
    mac = "deadbeefe303"
    esp = Box(mac, SANDBOX, BASE.hostname, HTTPS_API_PORT, user_agent=ESP32_OFW_AGENT, headers={"X-CFW-Build": str(BUILD + 50)})
    ofw = None
    try:
        status, result = upload_query(cfw.esp32_original_image(), "hostname=tc.local")
        assert status == 200
        original = result["image"]["build"]
        assert esp.request("GET", "/v1/time")[0] == 200
        # automatic delivery never offers the original firmware
        set_setting("cfw.update.mode", 1, mac)
        set_setting("cfw.update.channel", 3, mac)
        status, _, body = ota(esp, BUILD + 50)
        assert status != 200 or b"toniebox-esp32-eu" not in body
        entry = box_entry(esp)
        assert api("POST", f"/api/cfw/deliver?overlay={entry['id']}", {"build": original})[0] == 200
        status, _, body = ota(esp, BUILD + 50)
        assert status == 200 and b"toniebox-esp32-eu" in body and b"https://tc.local\x00" in body
        assert hashlib.sha256(body[:-64]).hexdigest().encode() == body[-64:]
        esp.close()
        # the box restarted into the original firmware, which runs its update check
        ofw = Box(mac, SANDBOX, BASE.hostname, HTTPS_API_PORT, user_agent=ESP32_OFW_AGENT)
        assert ofw.request("GET", "/v1/time")[0] == 200
        ota(ofw, 1701777214)
        assert setting_value("cfw.update.target", entry["id"]) == ""
    finally:
        api("POST", f"/api/cfw/deliver?overlay={mac}", {"build": 0})
        reset_setting("cfw.update.mode", mac)
        reset_setting("cfw.update.channel", mac)
        esp.close()
        if ofw is not None:
            ofw.close()


def library_entry(build, platform="cc3200"):
    status, data = api_json("GET", "/api/cfw/firmware")
    assert status == 200
    return next(entry for entry in data["images"] if entry["build"] == build and entry["platform"] == platform)


def test_release_package_with_setup_page():
    """a release package brings an image per platform and the setup page; the library tells when the
    page differs from the one of the older image, and item 7 serves the page of the firmware the box runs"""
    assert cfw.page_version(b"<html>x</html") == 913657113  # as the firmware computes it
    page1 = b"<html>page one</html>"
    page2 = b'<html><head><meta name="cfw-page-version" content="CFW_9.9.9"></head>page two</html>'
    readme = b"# Release\n"
    first, second, third = BUILD + 300, BUILD + 400, BUILD + 500
    packages = [
        # built from one commit, both images carry the same build number
        # the SD bootloader, its preloader and the card tree travel with the package but are no images
        {"cc3200/ng-cfw.bin": cfw.slot_image(first), "cc3200/ngbootloader.bin": bytes(range(256)) * 64,
         "cc3200/flash/sys/mcuimg.bin": bytes(range(256)) * 32, "cc3200/card/revvox/boot/ng-cfw1.bin": cfw.slot_image(first),
         "cc3200/card/revvox/boot/ngbootloader.bin": bytes(range(256)) * 64, "cc3200/card/cfw/setup.htm": b"<html>card copy</html>",
         "esp32/toniebox-cfw-esp32.bin": cfw.esp32_image(first), "setup.htm": page1, "README.md": readme},
        {"cc3200/ng-cfw.bin": cfw.slot_image(second), "setup.htm": page1},
        {"cc3200/ng-cfw.bin": cfw.slot_image(third), "setup.htm": page2},
    ]
    builds = [(first, "cc3200"), (first, "esp32"), (second, "cc3200"), (third, "cc3200")]
    mac = "deadbeefc031"
    runner = None
    try:
        package = cfw.release_package(packages[0])
        status, result = upload(package, "beta")
        assert status == 200 and sorted((i["build"], i["platform"]) for i in result["images"]) == [(first, "cc3200"), (first, "esp32")]
        assert result["message"] == "OK", result["message"]
        # kept for the installation in the browser, beside the CC3200 image only
        assert library_entry(first, "cc3200")["package"] and not library_entry(first, "esp32")["package"]
        status, body = api_bytes("GET", f"/api/cfw/firmware/package?build={first}")
        assert status == 200 and body == package
        for platform, version in (("cc3200", "CFW_0.2.0"), ("esp32", "CFW_0.3.0")):
            entry = library_entry(first, platform)
            # a page without its own version gets the one of the image it came with
            assert entry["page"] == cfw.page_version(page1) and entry["pageNew"] and entry["pageLabel"] == version
        assert upload(cfw.release_package(packages[1]), "beta")[0] == 200
        assert not library_entry(second)["package"]
        assert api_bytes("GET", f"/api/cfw/firmware/package?build={second}")[0] == 404
        assert library_entry(second)["page"] == cfw.page_version(page1) and not library_entry(second)["pageNew"]
        assert upload(cfw.release_package(packages[2]), "beta")[0] == 200
        assert library_entry(third)["page"] == cfw.page_version(page2) and library_entry(third)["pageNew"]
        assert library_entry(third)["pageLabel"] == "CFW_9.9.9"

        # item 7: the page of the box's firmware; the box's own value is remembered
        runner = Box(mac, SANDBOX, BASE.hostname, HTTPS_API_PORT, user_agent=CFW_AGENT, headers={"X-CFW-Build": str(third)})
        assert runner.request("GET", "/v1/time")[0] == 200
        status, _, body = runner.request("GET", f"/v1/ota/7?cv={cfw.page_version(page1)}")
        assert status == 200 and body == page2
        # the box installs it without a restart: from now on it counts as having it, not only from its next start
        assert box_entry(runner)["pageVersion"] == cfw.page_version(page2)
        assert runner.request("GET", f"/v1/ota/7?cv={cfw.page_version(page2)}")[0] == 304
        assert box_entry(runner)["pageVersion"] == cfw.page_version(page2)

        # a page alone: for one image, or as the default page of the images without one
        page3 = b'<!DOCTYPE html><html><head><meta name="cfw-page-version" content="CFW_9.9.10"></head></html>'
        status, result = upload_query(page3, f"build={second}&platform=cc3200")
        assert status == 200 and result["page"]["label"] == "CFW_9.9.10"
        assert library_entry(second)["page"] == cfw.page_version(page3) and library_entry(second)["pageNew"]
        # the image uploaded alone again keeps its page
        assert upload(cfw.slot_image(second), "beta")[0] == 200
        assert library_entry(second)["page"] == cfw.page_version(page3) and library_entry(second)["pageLabel"] == "CFW_9.9.10"
        status, result = upload_query(b"<html>default</html>", "")
        assert status == 200 and result["page"]["label"].startswith("#")
        assert api_json("GET", "/api/cfw/firmware")[1]["defaultPage"]["page"] == cfw.page_version(b"<html>default</html>")
        # kept in the firmware directory (a volume of the Docker image), not served as a static file
        assert (Path(SANDBOX) / "data" / "firmware" / "cfw" / "default.htm").read_bytes() == b"<html>default</html>"
        assert not (Path(SANDBOX) / "data" / "www" / "cfw" / "setup.htm").exists()
        assert upload_query(page3, "build=1&platform=cc3200")[0] == 400

        # a package packed again with compression is refused with a reason
        status, result = upload(cfw.release_package(packages[1], compressed=True), "beta")
        assert status == 400 and "compressed" in result["message"]
    finally:
        if runner is not None:
            runner.close()
        for build, platform in builds:
            api("POST", "/api/cfw/firmware/delete", {"build": build, "platform": platform})
        default_page = os.path.join(SANDBOX, "data", "firmware", "cfw", "default.htm")
        if os.path.exists(default_page):
            os.remove(default_page)


def test_setup_page_needs_a_firmware():
    """the page has its own version and names the firmware it needs at
    least (cfw-page-requires); item 7 does not serve it to a box whose firmware is older"""
    def page(version, needs):
        return f'<html><head><meta name="cfw-page-version" content="{version}"><meta name="cfw-page-requires" content="{needs}"></head></html>'.encode()

    fits, too_new = page("1.0", "CFW_0.1.6"), page("2.0", "CFW_9.9.9")
    first, second = BUILD + 900, BUILD + 1000
    mac = "deadbeefc033"
    runner = None
    try:
        for build, p in ((first, fits), (second, too_new)):
            assert upload(cfw.release_package({"cc3200/ng-cfw.bin": cfw.slot_image(build), "setup.htm": p}), "alpha")[0] == 200
        assert library_entry(first)["pageLabel"] == "1.0" and library_entry(first)["pageRequires"] == "CFW_0.1.6"
        assert library_entry(second)["pageLabel"] == "2.0" and library_entry(second)["pageRequires"] == "CFW_9.9.9"

        runner = Box(mac, SANDBOX, BASE.hostname, HTTPS_API_PORT, user_agent=CFW_AGENT, headers={"X-CFW-Build": str(first)})
        assert runner.request("GET", "/v1/time")[0] == 200
        status, _, body = runner.request("GET", "/v1/ota/7?cv=0")
        assert status == 200 and body == fits
        runner.close()
        # the image's own firmware (CFW_0.2.0) is older than the page asks for: the box keeps its page
        runner = Box(mac, SANDBOX, BASE.hostname, HTTPS_API_PORT, user_agent=CFW_AGENT, headers={"X-CFW-Build": str(second)})
        assert runner.request("GET", f"/v1/ota/7?cv={cfw.page_version(fits)}")[0] == 304
    finally:
        if runner is not None:
            runner.close()
        for build in (first, second):
            api("POST", "/api/cfw/firmware/delete", {"build": build, "platform": "cc3200"})


# last in the module: the box is offline afterwards until its next record
def test_goodbye_takes_the_box_offline_at_once(box, box_id, start):
    box.rtnl(cfw.record(cfw.FUNC_BATTERY, cfw.battery(3900), **start.next()))
    wait_until(lambda: box_entry(box)["online"])
    box.rtnl(cfw.record(cfw.FUNC_GOODBYE, b"", **start.next()))
    wait_until(lambda: not box_entry(box)["online"])
    assert api_json("GET", f"/api/cfw/status?overlay={box_id}")[1]["online"] is False


def test_picture_through_mqtt(box, box_id, start):
    # the box's own picture while nothing plays; without a model the empty one; a stream has a name and a picture
    config = Path(SANDBOX) / "config" / "tonieboxes.custom.json"
    before = config.read_bytes() if config.exists() else None
    broker = MqttBroker()
    event_ruid = "0A0B0C0D500304E0"

    def value(name):
        return next((broker.value(t) for t in list(broker.published) if t.endswith("/" + name)), None) or ""

    def picture(*frames):
        box.rtnl(*frames)
        return value("ContentPicture")

    def stopped():
        return picture(rtnl.frame(rtnl.log3(int(time.time()), 13)))

    try:
        config.write_text(json.dumps([{"id": "99-0001", "name": "Test", "img_src": "http://127.0.0.1:1/box.png"},
                                      {"id": "99-0002", "name": "Local", "img_src": "/custom_img/box.png"}]))
        set_setting("mqtt.hostname", "127.0.0.1")
        set_setting("mqtt.port", broker.port)
        set_setting("mqtt.enabled", True)
        set_setting("boxModel", "", box_id)
        wait_until(lambda: stopped().endswith("/img_empty.png"), timeout=30)
        set_setting("boxModel", "99-0001", box_id)
        wait_until(lambda: stopped() == "http://127.0.0.1:1/box.png")
        # content of its own without an entry in the tonies list
        def playing():
            return cfw.record(rtnl.FUNC_AUDIO_ID_CC3200, struct.pack("<I", 0x19000001), group=20, **start.next())

        wait_until(lambda: picture(playing()).endswith("/img_custom.png"))
        # kept by the broker for Home Assistant after a restart, with the entity itself
        assert any(t.endswith("/ContentPicture") and v.endswith("/img_custom.png") for t, v in list(broker.retained.items()))
        assert any(t.endswith("/ContentPicture/config") for t in list(broker.retained))
        assert not any(t.endswith("/Playback") for t in list(broker.retained))
        # the hidden tonie of a URL, known only by the path of the content the box opens
        set_setting("cfw.remote_control", True, box_id)
        send_hello(box, start)
        status, text = api("POST", f"/api/cfw/remote?overlay={box_id}", {"command": "play", "url": "http://127.0.0.1:9/picture.mp3"})
        assert status == 200, text
        ruid = json.loads(text)["ruid"].upper()

        def opened(name):
            return cfw.record(6480, f"CONTENT/{name[:8]}/{name[8:]}".encode() + bytes(9), group=22, **start.next())

        wait_until(lambda: picture(opened(ruid), playing()).endswith("/img_cfw_stream.png"))
        assert value("ContentTitle") == "Stream"
        # another content after it is no stream any more
        wait_until(lambda: picture(opened("0A0B0C0D500304E0"), playing()).endswith("/img_custom.png"))
        assert value("ContentTitle") == "Unknown"
        # the box says goodbye while it plays, then restarts while it plays: no end of the playback comes
        wait_until(lambda: picture(cfw.record(cfw.FUNC_GOODBYE, b"", **start.next())) == "http://127.0.0.1:1/box.png")
        assert value("Playback") == "OFF" and value("ContentTitle") == ""
        wait_until(lambda: picture(playing()).endswith("/img_custom.png"))
        start.sequence = 0
        wait_until(lambda: picture(cfw.hello(BUILD, CAPS_ALL, **start.next())) == "http://127.0.0.1:1/box.png")
        # an event tag plays nothing, and the box reports no end for it
        assert api("POST", f"/api/cfw/tag?ruid={event_ruid}", {"kind": "event", "event": {"actions": [{"action": 1, "mode": 0, "value": 3}]}})[0] == 200
        uid = cfw.tag_valid("E00403500D0C0B0A")
        starting = rtnl.frame(rtnl.log3(int(time.time()), 11))
        wait_until(lambda: picture(cfw.record(rtnl.FUNC_TAG_VALID_CC3200, uid, group=15, **start.next()), starting).endswith("/img_cfw_event.png"))
        assert value("ContentTitle") == "Event-Tag" and value("Playback") == "OFF"
        wait_until(lambda: picture(cfw.record(8630, uid, group=15, **start.next())) == "http://127.0.0.1:1/box.png")
        assert value("ContentTitle") == "" and value("Playback") == "OFF"
        set_setting("boxModel", "99-0002", box_id)
        wait_until(lambda: stopped().startswith("http") and stopped().endswith("/custom_img/box.png"))
        set_setting("boxModel", "99-0003", box_id)
        wait_until(lambda: stopped().endswith("/img_empty.png"))
    finally:
        set_setting("mqtt.enabled", False)
        reset_setting("mqtt.hostname")
        reset_setting("mqtt.port")
        reset_setting("boxModel", box_id)
        api("POST", f"/api/cfw/tag?ruid={event_ruid}", {"kind": "none"})
        reset_setting("cfw.remote_control", box_id)
        if before is None:
            config.unlink()
        else:
            config.write_bytes(before)
        broker.close()
