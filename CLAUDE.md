# Injectors

- Read `docs/inject_types/01-common-implementation.md` before writing an injector: platform callbacks, one result per asset, statuses.
- Look in `injector_common` before writing a helper: a behaviour used by several injectors lives there; an injector only reads its own tool's output.
- Statuses and callback actions come from `pyoaev.signatures.types` (`ExecutionStatus`, `InjectExecutionActions`): never redefine them. They are `(str, Enum)`: use `.value` in f-strings.
- Formatting, from the injector folder: `black .`, `isort --profile black -o pyoaev -p injector_common -p <package> .`, `flake8 --ignore=E,W .`.
