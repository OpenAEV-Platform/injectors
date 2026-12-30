class EmailSMTPInjectorError(Exception):
    """Base class for all email SMTP injector exceptions."""

    pass


class InvalidContractError(EmailSMTPInjectorError, ValueError):
    """Raised when a provided contract ID is invalid or unsupported."""

    pass


class CustomHeaderValidationError(EmailSMTPInjectorError, ValueError):
    """Raised when a custom email header is malformed or unsafe."""

    pass
