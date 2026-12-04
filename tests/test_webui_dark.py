from revengine.core.webui import _dark_diff


def test_dark_diff_ignores_text_change():
    light = 'span.a [0,0 10x10] teks 14px warna rgb(1, 1, 1) "Judul lama"'
    dark = 'span.a [5,5 12x12] teks 14px warna rgb(1, 1, 1) "Judul baru"'
    assert _dark_diff(light, dark) == []


def test_dark_diff_keeps_color_change():
    light = 'span.a [0,0 10x10] teks 14px warna rgb(1, 1, 1) "Judul lama"'
    dark = 'span.a [0,0 10x10] teks 14px warna rgb(9, 9, 9) "Judul baru"'
    assert _dark_diff(light, dark) == [dark]


def test_dark_diff_font_name_kept_in_key():
    light = 'button.b [0,0 5x5] teks 14px "DM Mono" rata center'
    dark = 'button.b [9,9 5x5] teks 14px "DM Mono" rata center'
    assert _dark_diff(light, dark) == []