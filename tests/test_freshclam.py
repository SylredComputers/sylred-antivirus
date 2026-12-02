"""FreshClam real: descarga de una base personalizada por HTTP y gestión de errores."""
from __future__ import annotations

import functools
import http.server
import os
import threading

import pytest

from sylredav.clamav import confgen
from sylredav.clamav.freshclam import FreshclamRunner
from sylredav.paths import locate_clamav
from sylredav.settings import Settings

def _has_freshclam() -> bool:
    try:
        locate_clamav()
        return True
    except FileNotFoundError:
        return False


pytestmark = pytest.mark.skipif(not _has_freshclam(), reason="freshclam no disponible")
ROOT_EXTRA = {"DatabaseOwner": "root"} if os.name != "nt" and os.geteuid() == 0 else {}


@pytest.fixture
def http_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "sylred-extra.ndb").write_text("Sylred.Test.Extra:0:*:53796c7265644d616c77617265\n")
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(repo))
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_freshclam_downloads_custom_database(app_paths_tmp, http_repo):
    bins = locate_clamav()
    confgen.write_configs(app_paths_tmp, bins, Settings(), 3499,
                          freshclam_extra=ROOT_EXTRA,
                          custom_urls=[f"{http_repo}/sylred-extra.ndb"], official=False)
    res = FreshclamRunner(app_paths_tmp, bins).run()
    assert res.success, res.output_tail
    assert (app_paths_tmp.db_dir / "sylred-extra.ndb").is_file()
    assert (app_paths_tmp.logs_dir / "freshclam.log").is_file()


def test_freshclam_reports_network_errors(app_paths_tmp):
    """Sin acceso al CDN de ClamAV debe fallar de forma controlada."""
    if os.environ.get("CI"):
        pytest.skip("En CI no se descargan las firmas oficiales (respeto al CDN de ClamAV)")
    bins = locate_clamav()
    confgen.write_configs(app_paths_tmp, bins, Settings(), 3499, freshclam_extra=ROOT_EXTRA)
    res = FreshclamRunner(app_paths_tmp, bins, timeout_s=300).run()
    if res.success:
        pytest.skip("Hay acceso real al CDN: la actualización funcionó")
    assert res.code not in (0, 1) and res.message
    print("Mensaje mostrado al usuario:", res.message, "| código", res.code)


def test_concurrent_update_is_rejected(app_paths_tmp):
    bins = locate_clamav()
    r = FreshclamRunner(app_paths_tmp, bins)
    r._lock.acquire()
    try:
        assert r.run().message == "Ya hay una actualización en curso"
    finally:
        r._lock.release()
