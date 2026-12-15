"""webexposure: find what your website exposes to the internet."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("webexposure")
except PackageNotFoundError:  # running from source without installing
    __version__ = "0.0.0"

USER_AGENT = f"webexposure/{__version__} (+https://github.com/seiryth/webexposure)"
