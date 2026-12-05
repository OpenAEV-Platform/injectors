from typing import Optional

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings


class CensysConfig(BaseSettings):
    """Censys Platform API credentials and settings.

    ``api_token`` (CENSYS_API_TOKEN, a Platform API personal access token) is
    the credential. ``api_id`` and ``api_secret`` (CENSYS_API_ID,
    CENSYS_API_SECRET) reach the legacy Search API, which Censys is retiring:
    a deprecated fallback used only when no token is set, kept one release.
    """

    api_token: Optional[SecretStr] = Field(
        default=None,
        description="Censys Platform API personal access token.",
    )
    organization_id: Optional[str] = Field(
        default=None,
        description="Censys organization id (optional): the searches bill the "
        "organization's credits instead of the user's.",
    )
    base_url: Optional[str] = Field(
        default=None,
        description="Base URL of the Censys API (default: "
        "https://api.platform.censys.io, or https://search.censys.io for the "
        "deprecated ID and secret).",
    )
    api_id: Optional[SecretStr] = Field(
        default=None,
        description="Deprecated: Censys Search API ID (legacy API).",
    )
    api_secret: Optional[SecretStr] = Field(
        default=None,
        description="Deprecated: Censys Search API secret (legacy API).",
    )
    per_page: int = Field(
        default=50,
        description="Number of results to request per page (Censys max: 100).",
    )
    max_pages: int = Field(
        default=10,
        description="Maximum number of result pages to follow before stopping "
        "(bounds API usage on broad queries).",
    )
