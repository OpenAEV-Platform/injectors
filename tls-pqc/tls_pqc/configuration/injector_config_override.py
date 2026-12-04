from pydantic import Field
from pyoaev.configuration import ConfigLoaderCollector


class InjectorConfigOverride(ConfigLoaderCollector):
    id: str = Field(
        description="A unique UUIDv4 identifier for this injector instance.",
    )
    name: str = Field(
        default="TLS and post-quantum readiness",
        description="Name of the injector.",
    )
    icon_filepath: str | None = Field(
        default="tls_pqc/img/icon-tls-pqc.png",
        description="Path to the icon file",
    )
