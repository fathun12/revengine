from revengine.adapters import jadx

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" android:versionCode="7" android:versionName="1.2.3" package="com.example.app">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>
    <uses-permission android:name="android.permission.INTERNET"/>
    <uses-permission android:name="android.permission.READ_SMS"/>
    <application android:debuggable="true">
        <activity android:name="com.example.app.MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>
    </application>
</manifest>
"""

JAVA = """package com.example.app;
interface Api {
    @GET("v1/users")
    Call<User> users();
}
class Config { String base = "https://api.example.com/v1"; }
"""


def build_output(tmp_path):
    out = tmp_path / "jadx"
    (out / "resources").mkdir(parents=True)
    (out / "resources" / "AndroidManifest.xml").write_text(MANIFEST, encoding="utf-8")
    app = out / "sources" / "com" / "example" / "app"
    app.mkdir(parents=True)
    (app / "Api.java").write_text(JAVA, encoding="utf-8")
    lib = out / "sources" / "androidx" / "core"
    lib.mkdir(parents=True)
    (lib / "Lib.java").write_text('class L { String u = "https://skipme.example.org/x"; }', encoding="utf-8")
    return out


def test_manifest_and_permissions(tmp_path):
    sections = {s.name: s for s in jadx.summarize(build_output(tmp_path))}
    assert list(sections) == ["Manifest", "Izin", "Kode", "Endpoint"]
    assert "com.example.app" in sections["Manifest"].headline
    assert "DEBUGGABLE" in sections["Manifest"].headline
    assert "READ_SMS" in sections["Izin"].headline


def test_endpoints_skip_library_code(tmp_path):
    sections = {s.name: s for s in jadx.summarize(build_output(tmp_path))}
    endpoint = sections["Endpoint"]
    assert endpoint.headline.startswith("1 URL dan 1 endpoint")
    assert "skipme" not in "\n".join(endpoint.detail)
    assert "GET v1/users" in endpoint.detail