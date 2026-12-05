import inspect

from revengine.core import webui


def test_motion_samples_clip_path_and_radius():
    js = webui._MOTION
    assert "function cp(cs)" in js
    assert "cs.clipPath" in js
    assert "function rd(cs)" in js
    assert "(tf(cs.transform) + cp(cs) + rd(cs)).trim()" in js


def test_motion_keeps_outermost_pinned_elements():
    js = webui._MOTION
    assert "__rvKeepPinned" in js
    assert "pin.has(c[0].parentElement)" in js


def test_screen_scan_has_scroll_up_phase():
    src = inspect.getsource(webui._screen_scan)
    assert "__rvKeepPinned = true" in src
    assert "digulir NAIK" in src


def test_motion_ranks_radius_and_clip_changes_first():
    js = webui._MOTION
    assert "rsig" in js
    assert "rc > 1 ? 100000 : 0" in js
    assert "pin: pn" in js
