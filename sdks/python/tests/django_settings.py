SECRET_KEY = "test-only"
ALLOWED_HOSTS = ["*"]
ROOT_URLCONF = "tests.django_urls"
MIDDLEWARE = ["ogauth.django.OgAuthMiddleware"]
OGAUTH = {"ISSUER": "https://auth.test", "AUDIENCE": "app-1"}
