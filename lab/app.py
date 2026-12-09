import gc
import socket
import time
import urllib.request

from django.conf import settings

settings.configure(
    DEBUG=False,
    SECRET_KEY="lab-only",
    ROOT_URLCONF=__name__,
    ALLOWED_HOSTS=["*"],
    DATABASES={
        "default": {
            "ENGINE": "django.db.backends.mysql",
            "HOST": "127.0.0.1",
            "PORT": 3306,
            "USER": "root",
            "PASSWORD": "whyslow",
            "NAME": "mysql",
            "CONN_MAX_AGE": 60,
        }
    },
)

from django.core.wsgi import get_wsgi_application
from django.db import connection
from django.http import HttpResponse
from django.urls import path

_HEAP = [[i] for i in range(500_000)]


def fast(request):
    return HttpResponse("ok")


def slow(request):
    time.sleep(1)
    return HttpResponse("ok")


def n1(request):
    with connection.cursor() as c:
        for i in range(30):
            c.execute("SELECT %s", [i])
            c.fetchone()
    return HttpResponse("ok")


def slowq(request):
    with connection.cursor() as c:
        c.execute("SELECT SLEEP(0.5)")
        c.fetchone()
    return HttpResponse("ok")


def gc_view(request):
    gc.collect()
    return HttpResponse("ok")


def api(request):
    # two calls to an outside service (lab/slow_api.py), no proxy so the call really goes to 127.0.0.1:8001
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for _ in range(2):
        opener.open("http://127.0.0.1:8001/").read()
    return HttpResponse("ok")


def hang(request):
    # a dependency that never answers (like a DB behind a dropped VPN): 10.255.255.1 swallows the SYN
    try:
        socket.create_connection(("10.255.255.1", 81), timeout=3)
    except OSError:
        pass
    return HttpResponse("gave up after 3 s")


urlpatterns = [
    path("fast/", fast),
    path("slow/", slow),
    path("n1/", n1),
    path("slowq/", slowq),
    path("gc/", gc_view),
    path("api/", api),
    path("hang/", hang),
]

application = get_wsgi_application()
