from revengine.core import webui


def test_motion_samples_clip_path():
    js = webui._MOTION
    assert "function cp(cs)" in js
    assert "cs.clipPath" in js
    assert "(tf(cs.transform) + cp(cs)).trim()" in js
