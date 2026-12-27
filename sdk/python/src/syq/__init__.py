"""Typed native-command and safe subprocess access to syq."""

from importlib.metadata import version as distribution_version

from ._stream_endpoints import StreamSource, StreamDestination
from ._streams import StreamReader, StreamWriter, AsyncStreamReader, AsyncStreamWriter
from ._defaults import CLIENT_DEFAULT, Timeout
from ._mapping import Mapping, AsyncMapping
from .async_client import AsyncClient, AsyncFindStream, AsyncMapStream
from .managed import PINNED_SYQ_VERSION, SyqInstallError, managed_executable
from .client import Client, FindStream, MapStream, Result, run, version
from .errors import (
    SyqError,
    SyqInvocationError,
    SyqOperationError,
    SyqOutputError,
    SyqProcessError,
    SyqProtocolError,
)
from .models import (
    AutomationEvent,
    BlockedDeletion,
    ProtocolMetadata,
    CpResult,
    Disposition,
    Hash,
    HashAlgorithm,
    Endpoint,
    EndpointKind,
    EndpointRole,
    EntryKind,
    ErrorClass,
    ErrorEvent,
    FindEntry,
    IgnoreFrom,
    MappingEntry,
    MappingStreamResult,
    MovePhase,
    MovePhaseStatus,
    MvResult,
    DestinationMetadata,
    OperationAction,
    OperationResult,
    OperationStatus,
    OsKind,
    PathValue,
    ProgressEvent,
    Timings,
    RelativePath,
    Retryability,
    RmResult,
    RunEvent,
    SelectionResult,
    SelectionStatus,
    RemovalDisposition,
    RemovalResult,
    RemovalTrace,
    RenameDisposition,
    RenameResult,
    SourceKept,
    TraceEvent,
    TraceReason,
)

_default_client = Client()
cp = _default_client.cp
mv = _default_client.mv
rm = _default_client.rm
map = _default_client.map
find = _default_client.find
ls = _default_client.ls
open_reader = _default_client.open_reader
open_writer = _default_client.open_writer

__all__ = [
    "StreamSource", "StreamDestination",
    "StreamReader", "StreamWriter", "AsyncStreamReader", "AsyncStreamWriter",
    "open_reader", "open_writer",
    "CLIENT_DEFAULT",
    "Timeout",
    "PINNED_SYQ_VERSION",
    "AsyncClient",
    "AsyncFindStream",
    "AsyncMapStream",
    "AutomationEvent",
    "BlockedDeletion",
    "ProtocolMetadata",
    "SyqError",
    "Client",
    "CpResult",
    "Disposition",
    "FindEntry",
    "FindStream",
    "Hash",
    "HashAlgorithm",
    "Endpoint",
    "EndpointKind",
    "EndpointRole",
    "EntryKind",
    "ErrorClass",
    "ErrorEvent",
    "IgnoreFrom",
    "Mapping",
    "AsyncMapping",
    "MapStream",
    "MappingEntry",
    "MappingStreamResult",
    "MovePhase",
    "MovePhaseStatus",
    "MvResult",
    "DestinationMetadata",
    "OperationAction",
    "OperationResult",
    "OperationStatus",
    "OsKind",
    "PathValue",
    "ProgressEvent",
    "Timings",
    "RelativePath",
    "Result",
    "Retryability",
    "RmResult",
    "RunEvent",
    "SelectionResult",
    "SelectionStatus",
    "RemovalDisposition",
    "RemovalResult",
    "RemovalTrace",
    "RenameDisposition",
    "RenameResult",
    "SourceKept",
    "SyqInstallError",
    "SyqInvocationError",
    "SyqOperationError",
    "SyqOutputError",
    "SyqProcessError",
    "SyqProtocolError",
    "TraceEvent",
    "TraceReason",
    "cp",
    "find",
    "ls",
    "managed_executable",
    "map",
    "mv",
    "rm",
    "run",
    "version",
]

__version__ = distribution_version("syq")
