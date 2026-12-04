from typing import List

from pyoaev.contracts import ContractBuilder
from pyoaev.contracts.contract_config import (
    Contract,
    ContractAttachment,
    ContractCardinality,
    ContractCheckbox,
    ContractConfig,
    ContractElement,
    ContractExpectations,
    ContractOutputElement,
    ContractOutputType,
    ContractText,
    ContractTextArea,
    ContractTuple,
    Expectation,
    ExpectationType,
    PrimitiveType,
    SecurityPlatformType,
    SupportedLanguage,
    prepare_contracts,
)
from pyoaev.security_domain.types import SecurityDomains

TYPE = "openaev_http"
HTTP_RAW_POST_CONTRACT = "5948c96c-4064-4c0d-b079-51ec33f31b91"
HTTP_RAW_PUT_CONTRACT = "bb503f7c-1f17-49e1-ac31-f4c2e99fd704"
HTTP_FORM_POST_CONTRACT = "a4794081-ccb5-41ef-9855-304ad5fdf4a9"
HTTP_FORM_PUT_CONTRACT = "d11d7694-29d1-4c1a-b1d7-9fc4251f0466"
HTTP_GET_CONTRACT = "611f223d-0e95-4f5b-ad89-a09ec2be50ae"


class HttpContracts:

    @staticmethod
    def build_contract():
        # Config
        contract_config = ContractConfig(
            type=TYPE,
            label={
                SupportedLanguage.en: "HTTP Request",
                SupportedLanguage.fr: "Requête HTTP",
            },
            color_dark="#00bcd4",
            color_light="#00bcd4",
            expose=True,
        )
        # Output
        output_url = ContractOutputElement(
            type=ContractOutputType.Text,
            field="url",
            isMultiple=False,
            isFindingCompatible=False,
            labels=["remote"],
        )
        # The raw HTTP response body, stored as a single non-finding-compatible
        # entry: it never shows up as a visible Finding, but stays usable as a
        # chaining/event filter. Omitted by the injector when the response has
        # no body.
        output_action_output = ContractOutputElement(
            type=ContractOutputType.ActionOutput,
            field="action_output",
            isMultiple=False,
            isFindingCompatible=False,
            labels=["remote"],
        )
        # Fields
        basic_auth_field = ContractCheckbox(
            key="basicAuth",
            label="Use basic authentication",
            defaultValue=False,
            mandatory=False,
        )
        username_field = ContractText(
            key="basicUser",
            label="Username",
            defaultValue="",
            mandatory=False,
            mandatoryConditionFields=[basic_auth_field.key],
            mandatoryConditionValues={basic_auth_field.key: True},
            visibleConditionFields=[basic_auth_field.key],
            visibleConditionValues={basic_auth_field.key: True},
            argumentType=PrimitiveType.Username,
        )
        basic_password = ContractText(
            key="basicPassword",
            label="Password",
            defaultValue="",
            mandatory=False,
            mandatoryConditionFields=[basic_auth_field.key],
            mandatoryConditionValues={basic_auth_field.key: True},
            visibleConditionFields=[basic_auth_field.key],
            visibleConditionValues={basic_auth_field.key: True},
            argumentType=PrimitiveType.Password,
        )
        auth_fields = [basic_auth_field, username_field, basic_password]
        expectation_items = [
            Expectation(
                expectation_type=ExpectationType.detection,
                expectation_name="Detection",
                expectation_description="",
                expectation_score=100,
                expectation_expectation_group=False,
                expectation_is_predefined=True,
                expectation_expected_security_platform_types=[
                    SecurityPlatformType.XDR,
                    SecurityPlatformType.SIEM,
                    SecurityPlatformType.NDR,
                ],
            ),
            Expectation(
                expectation_type=ExpectationType.prevention,
                expectation_name="Prevention",
                expectation_description="",
                expectation_score=100,
                expectation_expectation_group=False,
                expectation_is_predefined=True,
                expectation_expected_security_platform_types=[
                    SecurityPlatformType.XDR,
                    SecurityPlatformType.NDR,
                ],
            ),
            Expectation(
                expectation_type=ExpectationType.logging,
                expectation_name="Logging",
                expectation_description="",
                expectation_score=100,
                expectation_expectation_group=False,
                expectation_is_predefined=True,
                expectation_expected_security_platform_types=[
                    SecurityPlatformType.XDR,
                    SecurityPlatformType.SIEM,
                    SecurityPlatformType.NDR,
                ],
            ),
        ]
        expectations = ContractExpectations(
            key="expectations",
            label="Expectations",
            mandatory=False,
            cardinality=ContractCardinality.Multiple,
            availableExpectations=expectation_items,
        )
        # Post contract raw
        raw_post_fields: List[ContractElement] = (
            ContractBuilder()
            .mandatory(ContractText(key="uri", label="URL"))
            .add_fields(auth_fields)
            .optional(ContractTuple(key="headers", label="Headers"))
            .mandatory(ContractTextArea(key="body", label="Raw request data"))
            .optional(expectations)
            .build_fields()
        )
        outputs: List[ContractOutputElement] = (
            ContractBuilder()
            .add_outputs([output_url, output_action_output])
            .build_outputs()
        )
        raw_post_contract = Contract(
            contract_id=HTTP_RAW_POST_CONTRACT,
            config=contract_config,
            label={
                SupportedLanguage.en: "HTTP Request - POST (raw body)",
                SupportedLanguage.fr: "Requête HTTP - POST (body brut)",
            },
            fields=raw_post_fields,
            outputs=outputs,
            manual=False,
            domains=[SecurityDomains.WEB_APP.value],
        )
        raw_put_contract = Contract(
            contract_id=HTTP_RAW_PUT_CONTRACT,
            config=contract_config,
            label={
                SupportedLanguage.en: "HTTP Request - PUT (raw body)",
                SupportedLanguage.fr: "Requête HTTP - PUT (body brut)",
            },
            fields=raw_post_fields,
            outputs=outputs,
            manual=False,
            domains=[SecurityDomains.WEB_APP.value],
        )
        # Post contract form
        attachment_field = ContractAttachment(
            key="attachments",
            label="Attachments",
            cardinality=ContractCardinality.Multiple,
        )
        form_post_fields: List[ContractElement] = (
            ContractBuilder()
            .mandatory(ContractText(key="uri", label="URL"))
            .add_fields(auth_fields)
            .optional(ContractTuple(key="headers", label="Headers"))
            .optional(
                ContractTuple(
                    key="parts",
                    label="Form request data",
                    attachmentKey=attachment_field.key,
                )
            )
            .optional(attachment_field)
            .optional(expectations)
            .build_fields()
        )
        form_post_contract = Contract(
            contract_id=HTTP_FORM_POST_CONTRACT,
            config=contract_config,
            label={
                SupportedLanguage.en: "HTTP Request - POST (key/value)",
                SupportedLanguage.fr: "Requête HTTP - POST (clé/valeur)",
            },
            fields=form_post_fields,
            outputs=outputs,
            manual=False,
            domains=[SecurityDomains.WEB_APP.value],
        )
        form_put_contract = Contract(
            contract_id=HTTP_FORM_PUT_CONTRACT,
            config=contract_config,
            label={
                SupportedLanguage.en: "HTTP Request - PUT (key/value)",
                SupportedLanguage.fr: "Requête HTTP - PUT (clé/valeur)",
            },
            fields=form_post_fields,
            outputs=outputs,
            manual=False,
            domains=[SecurityDomains.WEB_APP.value],
        )
        # Get contract
        get_fields: List[ContractElement] = (
            ContractBuilder()
            .mandatory(ContractText(key="uri", label="URL"))
            .add_fields(auth_fields)
            .optional(ContractTuple(key="headers", label="Headers"))
            .optional(expectations)
            .build_fields()
        )
        get_contract = Contract(
            contract_id=HTTP_GET_CONTRACT,
            config=contract_config,
            label={
                SupportedLanguage.en: "HTTP Request - GET",
                SupportedLanguage.fr: "Requête HTTP - GET",
            },
            fields=get_fields,
            outputs=outputs,
            manual=False,
            domains=[SecurityDomains.WEB_APP.value],
        )
        return prepare_contracts(
            [
                raw_post_contract,
                form_post_contract,
                raw_put_contract,
                form_put_contract,
                get_contract,
            ]
        )
