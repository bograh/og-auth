from django.http import HttpRequest, JsonResponse
from django.urls import path

from ogauth.django import login_required, role_required


@login_required
def me(request: HttpRequest) -> JsonResponse:
    return JsonResponse({"sub": request.ogauth.subject})  # type: ignore[attr-defined]


@role_required("admin")
def admin(request: HttpRequest) -> JsonResponse:
    return JsonResponse({"ok": True})


def public(request: HttpRequest) -> JsonResponse:
    return JsonResponse({"ok": True})


urlpatterns = [path("me", me), path("admin", admin), path("public", public)]
