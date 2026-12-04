from pydantic import Field
from pyoaev.configuration import ConfigLoaderOAEV, Configuration, SettingsLoader

from tls_pqc.configuration.injector_config_override import InjectorConfigOverride
from tls_pqc.configuration.tls_pqc_configs import ConfigLoaderTlsPqc
from tls_pqc.contracts.tls_pqc_constants import TYPE
from tls_pqc.contracts.tls_pqc_contracts import TlsPqcContracts


class ConfigLoader(SettingsLoader):
    openaev: ConfigLoaderOAEV = Field(default_factory=ConfigLoaderOAEV)
    injector: InjectorConfigOverride = Field(default_factory=InjectorConfigOverride)
    tls_pqc: ConfigLoaderTlsPqc = Field(
        default_factory=ConfigLoaderTlsPqc,
        description="TLS and post-quantum readiness configurations.",
    )

    def to_daemon_config(self) -> Configuration:
        return Configuration(
            config_hints={
                # OpenAEV configuration (flattened)
                "openaev_url": {"data": str(self.openaev.url)},
                "openaev_token": {"data": self.openaev.token},
                "openaev_tenant_id": {"data": self.openaev.tenant_id},
                # Injector configuration (flattened)
                "injector_id": {"data": self.injector.id},
                "injector_name": {"data": self.injector.name},
                "injector_type": {"data": TYPE},
                "injector_contracts": {"data": TlsPqcContracts.build_contract()},
                "injector_author": {"data": self.injector.author},
                "injector_log_level": {"data": self.injector.log_level},
                "injector_icon_filepath": {"data": self.injector.icon_filepath},
            },
            config_base_model=self,
        )
