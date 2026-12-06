"""Read, validate, and select from pylock files.

The public data model classes are frozen, keyword-only dataclasses whose
attributes correspond to fields in the pylock file specification.
"""

from __future__ import annotations

__lazy_modules__ = {
    "collections.abc",
    "datetime",
    "hashlib",
    "hmac",
    "json",
    "secrets",
    "urllib.parse",
    f"{__spec__.parent}.markers",
    f"{__spec__.parent}.specifiers",
    f"{__spec__.parent}.tags",
    f"{__spec__.parent}.utils",
    f"{__spec__.parent}.version",
}

import dataclasses
import hashlib
import hmac
import json
import logging
import re
import secrets
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import (
    TYPE_CHECKING,
    Any,
    Protocol,
    TypeVar,
    cast,
)
from urllib.parse import unquote, urlparse

from ._structures import dict_state_pickle_compat
from .markers import (
    Environment,
    Marker,
    _pep440_python_full_version,
    default_environment,
    prepare_environment,
)
from .specifiers import SpecifierSet
from .tags import Tag, create_compatible_tags_selector, sys_tags
from .utils import (
    NormalizedName,
    canonicalize_name,
    is_normalized_name,
    parse_sdist_filename,
    parse_wheel_filename,
)
from .version import Version

if TYPE_CHECKING:  # pragma: no cover
    from collections.abc import Collection, Iterator
    from collections.abc import Set as AbstractSet
    from pathlib import Path

    from typing_extensions import Self

_logger = logging.getLogger(__name__)

__all__ = [
    "Package",
    "PackageArchive",
    "PackageDirectory",
    "PackageSdist",
    "PackageVcs",
    "PackageWheel",
    "Pylock",
    "PylockSelectError",
    "PylockUnsupportedVersionError",
    "PylockValidationError",
    "is_valid_pylock_path",
]


def __dir__() -> list[str]:
    return __all__


_T = TypeVar("_T")
_T2 = TypeVar("_T2")


class _FromMappingProtocol(Protocol):  # pragma: no cover
    @classmethod
    def _from_dict(cls, d: Mapping[str, Any]) -> Self: ...


_FromMappingProtocolT = TypeVar("_FromMappingProtocolT", bound=_FromMappingProtocol)


_PYLOCK_FILE_NAME_RE = re.compile(r"^pylock\.([^.]+)\.toml$")


def is_valid_pylock_path(path: Path) -> bool:
    """Check if the given path is a valid pylock file path."""
    return path.name == "pylock.toml" or bool(_PYLOCK_FILE_NAME_RE.fullmatch(path.name))


def _toml_key(key: str) -> str:
    return key.replace("_", "-")


def _toml_value(key: str, value: Any) -> Any:  # noqa: ANN401
    if isinstance(value, (Version, Marker, SpecifierSet)):
        return str(value)
    if isinstance(value, Sequence) and key == "environments":
        return [str(v) for v in value]
    return value


def _toml_dict_factory(data: list[tuple[str, Any]]) -> dict[str, Any]:
    return {
        _toml_key(key): _toml_value(key, value)
        for key, value in data
        if value is not None
    }


def _get(d: Mapping[str, Any], expected_type: type[_T], key: str) -> _T | None:
    """Get a value from the dictionary and verify it's the expected type."""
    if (value := d.get(key)) is None:
        return None
    if not isinstance(value, expected_type) or (
        # Special case: bool is a subclass of int, but TOML distinguishes the two
        expected_type is int and isinstance(value, bool)
    ):
        raise PylockValidationError(
            f"Unexpected type {type(value).__name__} "
            f"(expected {expected_type.__name__})",
            context=key,
        )
    return value


def _get_required(d: Mapping[str, Any], expected_type: type[_T], key: str) -> _T:
    """Get a required value from the dictionary and verify it's the expected type."""
    if (value := _get(d, expected_type, key)) is None:
        raise _PylockRequiredKeyError(key)
    return value


def _get_sequence(
    d: Mapping[str, Any], expected_item_type: type[_T], key: str
) -> Sequence[_T] | None:
    """Get a list value from the dictionary and verify it's the expected items type."""
    if (value := _get(d, Sequence, key)) is None:  # type: ignore[type-abstract]
        return None
    if isinstance(value, (str, bytes)):
        # special case: str and bytes are Sequences, but we want to reject it
        raise PylockValidationError(
            f"Unexpected type {type(value).__name__} (expected Sequence)",
            context=key,
        )
    for i, item in enumerate(value):
        if not isinstance(item, expected_item_type):
            raise PylockValidationError(
                f"Unexpected type {type(item).__name__} "
                f"(expected {expected_item_type.__name__})",
                context=f"{key}[{i}]",
            )
    return value


def _get_as(
    d: Mapping[str, Any],
    expected_type: type[_T],
    target_type: Callable[[_T], _T2],
    key: str,
) -> _T2 | None:
    """Get a value from the dictionary, verify it's the expected type,
    and convert to the target type.

    This assumes the target_type constructor accepts the value.
    """
    if (value := _get(d, expected_type, key)) is None:
        return None
    try:
        return target_type(value)
    except Exception as e:
        raise PylockValidationError(e, context=key) from e


def _get_required_as(
    d: Mapping[str, Any],
    expected_type: type[_T],
    target_type: Callable[[_T], _T2],
    key: str,
) -> _T2:
    """Get a required value from the dict, verify it's the expected type,
    and convert to the target type."""
    if (value := _get_as(d, expected_type, target_type, key)) is None:
        raise _PylockRequiredKeyError(key)
    return value


def _get_sequence_as(
    d: Mapping[str, Any],
    expected_item_type: type[_T],
    target_item_type: Callable[[_T], _T2],
    key: str,
) -> list[_T2] | None:
    """Get list value from dictionary and verify expected items type."""
    if (value := _get_sequence(d, expected_item_type, key)) is None:
        return None
    result = []
    try:
        for item in value:
            typed_item = target_item_type(item)
            result.append(typed_item)
    except Exception as e:
        raise PylockValidationError(e, context=f"{key}[{len(result)}]") from e
    return result


def _get_object(
    d: Mapping[str, Any], target_type: type[_FromMappingProtocolT], key: str
) -> _FromMappingProtocolT | None:
    """Get a dictionary value from the dictionary and convert it to a dataclass."""
    if (value := _get(d, Mapping, key)) is None:  # type: ignore[type-abstract]
        return None
    try:
        return target_type._from_dict(value)
    except Exception as e:
        raise PylockValidationError(e, context=key) from e


def _get_sequence_of_objects(
    d: Mapping[str, Any], target_item_type: type[_FromMappingProtocolT], key: str
) -> list[_FromMappingProtocolT] | None:
    """Get a list value from the dictionary and convert its items to a dataclass."""
    if (value := _get_sequence(d, Mapping, key)) is None:  # type: ignore[type-abstract]
        return None
    result: list[_FromMappingProtocolT] = []
    try:
        for item in value:
            typed_item = target_item_type._from_dict(item)
            result.append(typed_item)
    except Exception as e:
        raise PylockValidationError(e, context=f"{key}[{len(result)}]") from e
    return result


def _get_required_sequence_of_objects(
    d: Mapping[str, Any], target_item_type: type[_FromMappingProtocolT], key: str
) -> Sequence[_FromMappingProtocolT]:
    """Get a required list value from the dictionary and convert its items to a
    dataclass."""
    if (result := _get_sequence_of_objects(d, target_item_type, key)) is None:
        raise _PylockRequiredKeyError(key)
    return result


def _validate_normalized_name(name: str) -> NormalizedName:
    """Validate that a string is a NormalizedName."""
    if not is_normalized_name(name):
        raise PylockValidationError(f"Name {name!r} is not normalized")
    return NormalizedName(name)


def _validate_path_url(path: str | None, url: str | None) -> None:
    if not path and not url:
        raise PylockValidationError("path or url must be provided")


def _path_name(path: str | None) -> str | None:
    if not path:
        return None
    # If the path is relative it MAY use POSIX-style path separators explicitly
    # for portability
    return path.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]


def _url_name(url: str | None) -> str | None:
    if not url:
        return None
    url_path = urlparse(url).path
    # The last path component is percent-encoded, so decode it to the file name
    return unquote(url_path.rsplit("/", 1)[-1])


def _validate_hashes(hashes: Mapping[str, Any]) -> Mapping[str, Any]:
    if not hashes:
        raise PylockValidationError("At least one hash must be provided")
    if not all(isinstance(hash_val, str) for hash_val in hashes.values()):
        raise PylockValidationError("Hash values must be strings")
    return hashes


class PylockValidationError(Exception):
    """Raised when input data is not spec-compliant."""

    context: str | None = None
    message: str

    def __init__(
        self,
        cause: str | Exception,
        *,
        context: str | None = None,
    ) -> None:
        if isinstance(cause, PylockValidationError):
            if cause.context:
                self.context = (
                    f"{context}.{cause.context}" if context else cause.context
                )
            else:
                self.context = context
            self.message = cause.message
        else:
            self.context = context
            self.message = str(cause)

    def __str__(self) -> str:
        if self.context:
            return f"{self.message} in {self.context!r}"
        return self.message


class _PylockRequiredKeyError(PylockValidationError):
    def __init__(self, key: str) -> None:
        super().__init__("Missing required value", context=key)


class PylockUnsupportedVersionError(PylockValidationError):
    """Raised when encountering an unsupported `lock_version`."""


class PylockSelectError(Exception):
    """Base exception for errors raised by :meth:`Pylock.select` and
    :meth:`Pylock.approve_targets`.

    .. versionadded:: 26.1
    """


@dict_state_pickle_compat
@dataclass(frozen=True, kw_only=True, slots=True)
class PackageVcs:
    """A package installed from a version control system."""

    type: str
    url: str | None = None
    path: str | None = None
    requested_revision: str | None = None
    commit_id: str
    subdirectory: str | None = None

    @classmethod
    def _from_dict(cls, d: Mapping[str, Any]) -> Self:
        package_vcs = cls(
            type=_get_required(d, str, "type"),
            url=_get(d, str, "url"),
            path=_get(d, str, "path"),
            requested_revision=_get(d, str, "requested-revision"),
            commit_id=_get_required(d, str, "commit-id"),
            subdirectory=_get(d, str, "subdirectory"),
        )
        _validate_path_url(package_vcs.path, package_vcs.url)
        return package_vcs


@dict_state_pickle_compat
@dataclass(frozen=True, kw_only=True, slots=True)
class PackageDirectory:
    """A package installed from a local directory."""

    path: str
    editable: bool | None = None
    subdirectory: str | None = None

    @classmethod
    def _from_dict(cls, d: Mapping[str, Any]) -> Self:
        return cls(
            path=_get_required(d, str, "path"),
            editable=_get(d, bool, "editable"),
            subdirectory=_get(d, str, "subdirectory"),
        )


@dict_state_pickle_compat
@dataclass(frozen=True, kw_only=True, slots=True)
class PackageArchive:
    """A package installed from an archive."""

    url: str | None = None
    path: str | None = None
    size: int | None = None
    upload_time: datetime | None = None
    hashes: Mapping[str, str]
    subdirectory: str | None = None

    @classmethod
    def _from_dict(cls, d: Mapping[str, Any]) -> Self:
        package_archive = cls(
            url=_get(d, str, "url"),
            path=_get(d, str, "path"),
            size=_get(d, int, "size"),
            upload_time=_get(d, datetime, "upload-time"),
            hashes=_get_required_as(d, Mapping, _validate_hashes, "hashes"),  # type: ignore[type-abstract]
            subdirectory=_get(d, str, "subdirectory"),
        )
        _validate_path_url(package_archive.path, package_archive.url)
        return package_archive


@dict_state_pickle_compat
@dataclass(frozen=True, kw_only=True, slots=True)
class PackageSdist:
    """A source distribution for a package."""

    name: str | None = None
    upload_time: datetime | None = None
    url: str | None = None
    path: str | None = None
    size: int | None = None
    hashes: Mapping[str, str]

    @classmethod
    def _from_dict(cls, d: Mapping[str, Any]) -> Self:
        package_sdist = cls(
            name=_get(d, str, "name"),
            upload_time=_get(d, datetime, "upload-time"),
            url=_get(d, str, "url"),
            path=_get(d, str, "path"),
            size=_get(d, int, "size"),
            hashes=_get_required_as(d, Mapping, _validate_hashes, "hashes"),  # type: ignore[type-abstract]
        )
        _validate_path_url(package_sdist.path, package_sdist.url)
        return package_sdist

    @property
    def filename(self) -> str:
        """Get the filename of the sdist.

        .. versionadded:: 26.1
        """
        filename = self.name or _path_name(self.path) or _url_name(self.url)
        if not filename:
            raise PylockValidationError("Cannot determine sdist filename")
        return filename


@dict_state_pickle_compat
@dataclass(frozen=True, kw_only=True, slots=True)
class PackageWheel:
    """A wheel distribution for a package."""

    name: str | None = None
    upload_time: datetime | None = None
    url: str | None = None
    path: str | None = None
    size: int | None = None
    hashes: Mapping[str, str]

    @classmethod
    def _from_dict(cls, d: Mapping[str, Any]) -> Self:
        package_wheel = cls(
            name=_get(d, str, "name"),
            upload_time=_get(d, datetime, "upload-time"),
            url=_get(d, str, "url"),
            path=_get(d, str, "path"),
            size=_get(d, int, "size"),
            hashes=_get_required_as(d, Mapping, _validate_hashes, "hashes"),  # type: ignore[type-abstract]
        )
        _validate_path_url(package_wheel.path, package_wheel.url)
        return package_wheel

    @property
    def filename(self) -> str:
        """Get the filename of the wheel."""
        filename = self.name or _path_name(self.path) or _url_name(self.url)
        if not filename:
            raise PylockValidationError("Cannot determine wheel filename")
        return filename


@dict_state_pickle_compat
@dataclass(frozen=True, kw_only=True, slots=True)
class Package:
    """A package entry in a pylock file.

    A package has either distribution files or one direct source (VCS,
    directory, or archive).
    """

    name: NormalizedName
    version: Version | None = None
    marker: Marker | None = None
    requires_python: SpecifierSet | None = None
    dependencies: Sequence[Mapping[str, Any]] | None = None
    vcs: PackageVcs | None = None
    directory: PackageDirectory | None = None
    archive: PackageArchive | None = None
    index: str | None = None
    sdist: PackageSdist | None = None
    wheels: Sequence[PackageWheel] | None = None
    attestation_identities: Sequence[Mapping[str, Any]] | None = None
    tool: Mapping[str, Any] | None = None

    @classmethod
    def _from_dict(cls, d: Mapping[str, Any]) -> Self:
        package = cls(
            name=_get_required_as(d, str, _validate_normalized_name, "name"),
            version=_get_as(d, str, Version, "version"),
            requires_python=_get_as(d, str, SpecifierSet, "requires-python"),
            dependencies=_get_sequence(d, Mapping, "dependencies"),  # type: ignore[type-abstract]
            marker=_get_as(d, str, Marker, "marker"),
            vcs=_get_object(d, PackageVcs, "vcs"),
            directory=_get_object(d, PackageDirectory, "directory"),
            archive=_get_object(d, PackageArchive, "archive"),
            index=_get(d, str, "index"),
            sdist=_get_object(d, PackageSdist, "sdist"),
            wheels=_get_sequence_of_objects(d, PackageWheel, "wheels"),
            attestation_identities=_get_sequence(d, Mapping, "attestation-identities"),  # type: ignore[type-abstract]
            tool=_get(d, Mapping, "tool"),  # type: ignore[type-abstract]
        )
        distributions = bool(package.sdist) + len(package.wheels or [])
        direct_urls = (
            bool(package.vcs) + bool(package.directory) + bool(package.archive)
        )
        if distributions > 0 and direct_urls > 0:
            raise PylockValidationError(
                "None of vcs, directory, archive must be set if sdist or wheels are set"
            )
        if distributions == 0 and direct_urls != 1:
            raise PylockValidationError(
                "Exactly one of vcs, directory, archive must be set "
                "if sdist and wheels are not set"
            )
        for i, wheel in enumerate(package.wheels or []):
            try:
                (name, version, _, _) = parse_wheel_filename(wheel.filename)
            except Exception as e:
                raise PylockValidationError(
                    f"Invalid wheel filename {wheel.filename!r}",
                    context=f"wheels[{i}]",
                ) from e
            if name != package.name:
                raise PylockValidationError(
                    f"Name in {wheel.filename!r} is not consistent with "
                    f"package name {package.name!r}",
                    context=f"wheels[{i}]",
                )
            if package.version and version != package.version:
                raise PylockValidationError(
                    f"Version in {wheel.filename!r} is not consistent with "
                    f"package version {str(package.version)!r}",
                    context=f"wheels[{i}]",
                )
        if package.sdist:
            try:
                name, version = parse_sdist_filename(package.sdist.filename)
            except Exception as e:
                raise PylockValidationError(
                    f"Invalid sdist filename {package.sdist.filename!r}",
                    context="sdist",
                ) from e
            if name != package.name:
                raise PylockValidationError(
                    f"Name in {package.sdist.filename!r} is not consistent with "
                    f"package name {package.name!r}",
                    context="sdist",
                )
            if package.version and version != package.version:
                raise PylockValidationError(
                    f"Version in {package.sdist.filename!r} is not consistent with "
                    f"package version {str(package.version)!r}",
                    context="sdist",
                )
        try:
            for i, attestation_identity in enumerate(  # noqa: B007
                package.attestation_identities or []
            ):
                _get_required(attestation_identity, str, "kind")
        except Exception as e:
            raise PylockValidationError(
                e, context=f"attestation-identities[{i}]"
            ) from e
        return package

    @property
    def is_direct(self) -> bool:
        return not (self.sdist or self.wheels)


_APPROVAL_KEY_LENGTH = 32
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")


@dict_state_pickle_compat
@dataclass(frozen=True, kw_only=True, slots=True)
class _ApprovedTarget:
    """The approved wheel selection for one target of an approved lock.

    ``environment`` holds the marker environment of the target and ``tags``
    its supported tags, serialized as ``(interpreter, abi, platform)``
    triples in decreasing preference order. ``packages`` maps canonical
    package names to the approved ``(filename, sha256)`` pair. ``proof``
    authenticates all of the above, together with ``approval_id`` and the
    target name, against the approval key.
    """

    approval_id: str
    environment: dict[str, str]
    tags: tuple[tuple[str, str, str], ...]
    packages: dict[str, tuple[str, str]]
    proof: str


def _check_approval_key(key: object) -> bytes:
    """Check that an approval key is 32 bytes."""
    if not isinstance(key, bytes) or len(key) != _APPROVAL_KEY_LENGTH:
        raise PylockValidationError("Approval key must be 32 bytes", context="key")
    return key


def _check_approval_profiles(profiles: object) -> Mapping[Any, Any]:
    """Check that approval profiles are a non-empty mapping."""
    if not isinstance(profiles, Mapping) or not profiles:
        raise PylockValidationError(
            "profiles must be a non-empty mapping of target names to "
            "(environment, tags) pairs",
            context="profiles",
        )
    return profiles


def _check_approval_environment(environment: object) -> dict[str, str]:
    """Validate an approval target environment, returned as a plain dict."""
    if not isinstance(environment, Mapping):
        raise PylockValidationError(
            f"Unexpected type {type(environment).__name__} (expected Mapping)",
            context="environment",
        )
    if not all(isinstance(key, str) for key in environment):
        raise PylockValidationError(
            "Approval environment keys must be strings", context="environment"
        )
    if set(environment) != set(default_environment()):
        raise PylockValidationError(
            "Approval environment keys must match default_environment()",
            context="environment",
        )
    if not all(isinstance(value, str) for value in environment.values()):
        raise PylockValidationError(
            "Approval environment values must be strings", context="environment"
        )
    return dict(environment)


def _check_approval_tags(tags: object) -> list[Tag]:
    """Validate an approval target tags sequence."""
    if isinstance(tags, (str, bytes)) or not isinstance(tags, Sequence) or not tags:
        raise PylockValidationError(
            "Approval tags must be a non-empty sequence of Tag", context="tags"
        )
    for i, tag in enumerate(tags):
        if not isinstance(tag, Tag):
            raise PylockValidationError(
                f"Unexpected type {type(tag).__name__} (expected Tag)",
                context=f"tags[{i}]",
            )
    return list(tags)


def _check_approval_tag_triples(tags: object) -> tuple[tuple[str, str, str], ...]:
    """Validate approval tags in their serialized triple form."""
    if isinstance(tags, (str, bytes)) or not isinstance(tags, Sequence) or not tags:
        raise PylockValidationError(
            "Approval tags must be a non-empty sequence", context="tags"
        )
    triples = []
    for i, tag in enumerate(tags):
        if (
            isinstance(tag, (str, bytes))
            or not isinstance(tag, Sequence)
            or len(tag) != 3
            or not all(isinstance(part, str) for part in tag)
        ):
            raise PylockValidationError(
                "Approval tags must be (interpreter, abi, platform) triples of strings",
                context=f"tags[{i}]",
            )
        triples.append((tag[0], tag[1], tag[2]))
    return tuple(triples)


def _check_approval_packages(packages: object) -> dict[str, tuple[str, str]]:
    """Validate an approval package name to (filename, sha256) mapping."""
    if not isinstance(packages, Mapping):
        raise PylockValidationError(
            f"Unexpected type {type(packages).__name__} (expected Mapping)",
            context="packages",
        )
    approved_packages: dict[str, tuple[str, str]] = {}
    for name, artifact in packages.items():
        context = f"packages[{name!r}]"
        if not isinstance(name, str) or not is_normalized_name(name):
            raise PylockValidationError(
                f"Name {name!r} is not normalized", context="packages"
            )
        if (
            isinstance(artifact, (str, bytes))
            or not isinstance(artifact, Sequence)
            or len(artifact) != 2
            or not all(isinstance(item, str) for item in artifact)
        ):
            raise PylockValidationError(
                "Approved artifacts must be (filename, sha256) pairs of strings",
                context=context,
            )
        filename, sha256 = artifact
        try:
            filename_name = parse_wheel_filename(filename)[0]
        except Exception as e:
            raise PylockValidationError(
                f"Invalid wheel filename {filename!r}", context=context
            ) from e
        if filename_name != name:
            raise PylockValidationError(
                f"Name in {filename!r} is not consistent with package name {name!r}",
                context=context,
            )
        if not _SHA256_HEX_RE.fullmatch(sha256):
            raise PylockValidationError(
                "Approved sha256 must be 64 lowercase hexadecimal characters",
                context=context,
            )
        approved_packages[name] = (filename, sha256)
    return approved_packages


def _approval_proof(
    key: bytes,
    approval_id: str,
    target: str,
    environment: Mapping[str, str],
    tags: Sequence[Sequence[str]],
    packages: Mapping[str, Sequence[str]],
) -> str:
    """Compute the HMAC authenticating an approved target."""
    message = json.dumps(
        {
            "approval_id": approval_id,
            "target": target,
            "environment": environment,
            "tags": tags,
            "packages": packages,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()


_CheckedApproval = tuple[
    dict[str, str], tuple[tuple[str, str, str], ...], dict[str, tuple[str, str]]
]


def _check_approved_target(approved: _ApprovedTarget) -> _CheckedApproval:
    """Validate an approved target record held by a Pylock instance."""
    record: Any = approved
    if not isinstance(record.approval_id, str) or not record.approval_id:
        raise PylockValidationError("Approval id must be a non-empty string")
    environment = _check_approval_environment(record.environment)
    tag_triples = _check_approval_tag_triples(record.tags)
    packages = _check_approval_packages(record.packages)
    if not isinstance(record.proof, str) or not record.proof:
        raise PylockValidationError("Approval proof must be a non-empty string")
    return environment, tag_triples, packages


def _approval_to_dict(target: str, approved: _ApprovedTarget) -> dict[str, Any]:
    """Serialize an approved target to TOML-compatible data."""
    return {
        "id": approved.approval_id,
        "target": target,
        "environment": dict(approved.environment),
        "tags": [list(tag) for tag in approved.tags],
        "packages": {
            name: [filename, sha256]
            for name, (filename, sha256) in approved.packages.items()
        },
        "proof": approved.proof,
    }


def _approval_from_dict(
    d: Mapping[str, Any], key: bytes
) -> tuple[str, _ApprovedTarget]:
    """Validate approval data and authenticate it with the approval key."""
    try:
        key = _check_approval_key(key)
        approval_id = _get_required(d, str, "id")
        target = _get_required(d, str, "target")
        environment = _check_approval_environment(
            _get_required(d, Mapping, "environment")  # type: ignore[type-abstract]
        )
        tags = _check_approval_tag_triples(
            _get_required(d, Sequence, "tags")  # type: ignore[type-abstract]
        )
        packages = _check_approval_packages(
            _get_required(d, Mapping, "packages")  # type: ignore[type-abstract]
        )
        proof = _get_required(d, str, "proof")
    except PylockValidationError as e:
        raise PylockValidationError(e, context="approval") from e
    if not target:
        raise PylockValidationError(
            "Approval target must be a non-empty string", context="approval.target"
        )
    expected_proof = _approval_proof(
        key, approval_id, target, environment, tags, packages
    )
    if not hmac.compare_digest(proof, expected_proof):
        raise PylockValidationError("Approval proof does not match", context="approval")
    approved = _ApprovedTarget(
        approval_id=approval_id,
        environment=environment,
        tags=tags,
        packages=packages,
        proof=proof,
    )
    return target, approved


@dict_state_pickle_compat
@dataclass(frozen=True, kw_only=True, slots=True)
class Pylock:
    """Represent a validated pylock file."""

    lock_version: Version
    environments: Sequence[Marker] | None = None
    requires_python: SpecifierSet | None = None
    extras: Sequence[NormalizedName] | None = None
    dependency_groups: Sequence[str] | None = None
    default_groups: Sequence[str] | None = None
    created_by: str
    packages: Sequence[Package]
    tool: Mapping[str, Any] | None = None
    approvals: Mapping[str, _ApprovedTarget] | None = None

    @classmethod
    def _from_dict(cls, d: Mapping[str, Any]) -> Self:
        pylock = cls(
            lock_version=_get_required_as(d, str, Version, "lock-version"),
            environments=_get_sequence_as(d, str, Marker, "environments"),
            extras=_get_sequence_as(d, str, _validate_normalized_name, "extras"),
            dependency_groups=_get_sequence(d, str, "dependency-groups"),
            default_groups=_get_sequence(d, str, "default-groups"),
            created_by=_get_required(d, str, "created-by"),
            requires_python=_get_as(d, str, SpecifierSet, "requires-python"),
            packages=_get_required_sequence_of_objects(d, Package, "packages"),
            tool=_get(d, Mapping, "tool"),  # type: ignore[type-abstract]
        )
        # Prereleases of the next major version are unsupported too.
        if not Version("1") <= pylock.lock_version < Version("2.dev0"):
            raise PylockUnsupportedVersionError(
                f"pylock version {pylock.lock_version} is not supported"
            )
        if pylock.lock_version > Version("1.0"):
            _logger.warning(
                "pylock minor version %s is not supported", pylock.lock_version
            )
        return pylock

    @classmethod
    def from_dict(
        cls, d: Mapping[str, Any], /, *, approval_key: bytes | None = None
    ) -> Self:
        """Create and validate a Pylock instance from a TOML dictionary.

        Raises :class:`PylockValidationError` if the input data is not
        spec-compliant.

        If the dictionary carries approval data, as produced by
        :meth:`to_dict` with *approval_target*, *approval_key* must be
        provided to authenticate it. The restored instance then only
        carries the approved target the data was exported for.

        .. versionchanged:: 26.5
            Added the *approval_key* parameter.
        """
        pylock = cls._from_dict(d)
        approval = _get(d, Mapping, "approval")  # type: ignore[type-abstract]
        if approval is None:
            return pylock
        if approval_key is None:
            raise PylockValidationError(
                "Approval data requires providing approval_key",
                context="approval",
            )
        target, approved = _approval_from_dict(approval, approval_key)
        return dataclasses.replace(pylock, approvals={target: approved})

    def to_dict(self, *, approval_target: str | None = None) -> Mapping[str, Any]:
        """Convert the Pylock instance to a TOML dictionary.

        Approval data recorded by :meth:`approve_targets` is not part of the
        dictionary by default. If *approval_target* is given, the dictionary
        includes the approval data of that target only, which
        :meth:`from_dict` can restore with the approval key.

        .. versionchanged:: 26.5
            Added the *approval_target* parameter.
        """
        d = dataclasses.asdict(self, dict_factory=_toml_dict_factory)
        d.pop("approvals", None)
        if approval_target is None:
            return d
        target: Any = approval_target
        if not isinstance(target, str) or not target:
            raise PylockValidationError("approval_target must be a non-empty string")
        approvals = self.approvals or {}
        if target not in approvals:
            raise PylockValidationError(f"No approval for target {target!r}")
        approved = approvals[target]
        if not isinstance(approved, _ApprovedTarget):
            raise PylockValidationError(f"Invalid approval data for target {target!r}")
        d["approval"] = _approval_to_dict(target, approved)
        return d

    def validate(self) -> None:
        """Validate the Pylock instance against the specification.

        Raises :class:`PylockValidationError` otherwise."""
        self.from_dict(self.to_dict())

    def approve_targets(
        self,
        profiles: Mapping[str, tuple[Environment, Sequence[Tag]]],
        *,
        key: bytes,
    ) -> Self:
        """Approve the wheel selection for a set of targets.

        Each target is a name mapped to an ``(environment, tags)`` pair,
        where *environment* has the keys of
        :func:`~packaging.markers.default_environment` with string values
        and *tags* is a non-empty sequence of :class:`~packaging.tags.Tag`.
        For every target, packages are selected as with :meth:`select`
        (with default extras and dependency groups); every selected
        artifact must be a wheel with a ``sha256`` hash of 64 lowercase
        hexadecimal characters. The target input and the mapping of
        canonical package names to the selected ``(filename, sha256)``
        pair are recorded and authenticated with *key*, which must be
        32 bytes.

        Returns a new :class:`Pylock` carrying the approvals, one
        ``approval_id`` per call. Use :meth:`to_dict` with
        *approval_target* to export the approval data of a single target,
        and :meth:`from_dict` with *approval_key* to restore it.

        This method must be used on valid Pylock instances (i.e. one
        obtained from :meth:`Pylock.from_dict` or if constructed manually,
        after calling :meth:`Pylock.validate`).

        Raises :class:`PylockSelectError` if *profiles* or *key* are
        invalid, or if the selection for a target cannot be approved.

        .. versionadded:: 26.5
        """
        try:
            key = _check_approval_key(key)
            checked_profiles = _check_approval_profiles(profiles)
        except PylockValidationError as e:
            raise PylockSelectError(e.message) from e
        approval_id = secrets.token_hex(16)
        approvals: dict[str, _ApprovedTarget] = {}
        for target, profile in checked_profiles.items():
            if not isinstance(target, str) or not target:
                raise PylockSelectError(
                    f"Approval target names must be non-empty strings, got {target!r}"
                )
            try:
                profile_environment, profile_tags = profile
            except (TypeError, ValueError) as e:
                raise PylockSelectError(
                    f"Approval profile for target {target!r} must be an "
                    f"(environment, tags) pair"
                ) from e
            try:
                environment = _check_approval_environment(profile_environment)
                tags = _check_approval_tags(profile_tags)
            except PylockValidationError as e:
                raise PylockSelectError(
                    f"Invalid approval profile for target {target!r}: {e}"
                ) from e
            packages: dict[str, tuple[str, str]] = {}
            for package, dist in self._select(
                environment=cast("Environment", environment),
                tags=tags,
            ):
                if not isinstance(dist, PackageWheel):
                    raise PylockSelectError(
                        f"Cannot approve target {target!r}: package "
                        f"{package.name!r} selects "
                        f"{type(dist).__name__}, only wheels can be approved"
                    )
                sha256 = dist.hashes.get("sha256")
                if not isinstance(sha256, str) or not _SHA256_HEX_RE.fullmatch(sha256):
                    raise PylockSelectError(
                        f"Cannot approve target {target!r}: wheel "
                        f"{dist.filename!r} of package {package.name!r} has "
                        f"no sha256 hash of 64 lowercase hexadecimal "
                        f"characters"
                    )
                packages[package.name] = (dist.filename, sha256)
            tag_triples = tuple(
                (tag.interpreter, tag.abi, tag.platform) for tag in tags
            )
            approvals[target] = _ApprovedTarget(
                approval_id=approval_id,
                environment=environment,
                tags=tag_triples,
                packages=packages,
                proof=_approval_proof(
                    key, approval_id, target, environment, tag_triples, packages
                ),
            )
        return dataclasses.replace(self, approvals=approvals)

    def select(
        self,
        *,
        environment: Environment | None = None,
        tags: Sequence[Tag] | None = None,
        extras: Collection[str] | None = None,
        dependency_groups: Collection[str] | None = None,
        prefer_sdist_predicate: Callable[[NormalizedName], bool] | None = None,
        approved_plan: Pylock | None = None,
        approval_target: str | None = None,
    ) -> Iterator[
        tuple[
            Package,
            PackageVcs
            | PackageDirectory
            | PackageArchive
            | PackageWheel
            | PackageSdist,
        ]
    ]:
        """Select what to install from the lock file.

        The *environment* and *tags* parameters represent the environment being
        selected for. If unspecified, ``packaging.markers.default_environment()`` and
        ``packaging.tags.sys_tags()`` are used.

        The *extras* parameter represents the extras to install.

        The *dependency_groups* parameter represents the groups to install. If
        unspecified, the default groups are used.

        The *prefer_sdist_predicate* parameter is called for packages with a source
        distribution. If it returns ``True``, the source distribution is selected
        before attempting wheel compatibility. If no source distribution is
        available, wheel selection proceeds as usual without calling the predicate.

        The *approved_plan* and *approval_target* parameters select from an
        approved plan instead (see :meth:`approve_targets`). They must be
        provided together and cannot be combined with the parameters above:
        the target input recorded at approval time is used to recompute the
        applicable packages of this lock, which must be the same set as at
        approval time, and each package is paired with the approved wheel,
        which must still be present and compatible in this lock. Only
        ``(Package, PackageWheel)`` pairs are yielded, and no result is
        produced at all if any check fails.

        This method must be used on valid Pylock instances (i.e. one obtained
        from :meth:`Pylock.from_dict` or if constructed manually, after calling
        :meth:`Pylock.validate`).

        .. versionadded:: 26.1

        .. versionchanged:: 26.3
            Added the *prefer_sdist_predicate* parameter.

        .. versionchanged:: 26.4
            Raise :class:`PylockSelectError` if passed extras or dependency groups
            that are not declared in the corresponding pylock fields.

        .. versionchanged:: 26.5
            Added the *approved_plan* and *approval_target* parameters.
        """
        if approved_plan is None and approval_target is None:
            yield from self._select(
                environment=environment,
                tags=tags,
                extras=extras,
                dependency_groups=dependency_groups,
                prefer_sdist_predicate=prefer_sdist_predicate,
            )
            return
        if approved_plan is None or approval_target is None:
            raise PylockSelectError(
                "approved_plan and approval_target must be provided together"
            )
        if (
            environment is not None
            or tags is not None
            or extras is not None
            or dependency_groups is not None
            or prefer_sdist_predicate is not None
        ):
            raise PylockSelectError(
                "environment, tags, extras, dependency_groups and "
                "prefer_sdist_predicate cannot be combined with "
                "approved_plan and approval_target; the approved target "
                "input is used instead"
            )
        yield from self._select_approved(approved_plan, approval_target)

    def _select_approved(
        self, approved_plan: Pylock, approval_target: str
    ) -> Iterator[tuple[Package, PackageWheel]]:
        """Select the approved wheels of an approved plan from this lock.

        All checks are performed before anything is yielded, so that no
        partial result is produced on error.
        """
        plan: Any = approved_plan
        if not isinstance(plan, Pylock):
            raise PylockSelectError(
                f"approved_plan must be a Pylock instance, got {type(plan).__name__}"
            )
        target: Any = approval_target
        if not isinstance(target, str) or not target:
            raise PylockSelectError("approval_target must be a non-empty string")
        approvals = plan.approvals
        if not approvals or target not in approvals:
            raise PylockSelectError(
                f"The approved plan has no approval for target {target!r}"
            )
        approved = approvals[target]
        if not isinstance(approved, _ApprovedTarget):
            raise PylockSelectError(f"Invalid approval data for target {target!r}")
        try:
            environment, tag_triples, packages = _check_approved_target(approved)
        except PylockValidationError as e:
            raise PylockSelectError(
                f"Invalid approval data for target {target!r}: {e}"
            ) from e

        tags = [Tag(*triple) for triple in tag_triples]

        # Recompute the applicable packages of this lock with the target
        # input recorded at approval time; the resulting set of package
        # names must be the same as at approval time.
        selected_packages = [
            package
            for package, _ in self._select(
                environment=cast("Environment", environment),
                tags=tags,
            )
        ]
        selected_names = {package.name for package in selected_packages}
        if selected_names != set(packages):
            missing = sorted(set(packages) - selected_names)
            extra = sorted(selected_names - set(packages))
            raise PylockSelectError(
                f"The packages selected for target {target!r} do "
                f"not match the approved plan: "
                f"{f'missing {missing}' if missing else ''}"
                f"{', ' if missing and extra else ''}"
                f"{f'unexpected {extra}' if extra else ''}"
            )

        # Pair each package with the approved wheel: it must still be
        # present in the package entry, compatible with the approved tags,
        # and match the approved filename and digest. Better ranked
        # candidates cannot replace it, and there is no sdist fallback.
        supported_tags = frozenset(tags)
        result: list[tuple[Package, PackageWheel]] = []
        for package in selected_packages:
            filename, sha256 = packages[package.name]
            approved_wheel = next(
                (
                    wheel
                    for wheel in package.wheels or ()
                    if wheel.filename == filename
                    and wheel.hashes.get("sha256") == sha256
                    and not parse_wheel_filename(wheel.filename)[-1].isdisjoint(
                        supported_tags
                    )
                ),
                None,
            )
            if approved_wheel is None:
                raise PylockSelectError(
                    f"No wheel matching the approved plan for package "
                    f"{package.name!r} at target {target!r} "
                    f"(expected {filename!r} with sha256 {sha256!r})"
                )
            result.append((package, approved_wheel))
        yield from result

    def _select(
        self,
        *,
        environment: Environment | None = None,
        tags: Sequence[Tag] | None = None,
        extras: Collection[str] | None = None,
        dependency_groups: Collection[str] | None = None,
        prefer_sdist_predicate: Callable[[NormalizedName], bool] | None = None,
    ) -> Iterator[
        tuple[
            Package,
            PackageVcs
            | PackageDirectory
            | PackageArchive
            | PackageWheel
            | PackageSdist,
        ]
    ]:
        """Select what to install from the lock file."""
        canonical_extras = {canonicalize_name(extra) for extra in extras or ()}
        unknown_extras = canonical_extras - set(self.extras or ())
        if unknown_extras:
            raise PylockSelectError(
                f"Undeclared extras: {', '.join(sorted(unknown_extras))}"
            )

        canonical_dependency_groups = {
            canonicalize_name(dependency_group)
            for dependency_group in dependency_groups or ()
        }
        unknown_dependency_groups = canonical_dependency_groups - {
            canonicalize_name(dependency_group)
            for dependency_group in [
                *(self.dependency_groups or ()),
                *(self.default_groups or ()),
            ]
        }
        if unknown_dependency_groups:
            raise PylockSelectError(
                f"Undeclared dependency groups: "
                f"{', '.join(sorted(unknown_dependency_groups))}"
            )

        compatible_tags_selector = create_compatible_tags_selector(
            tags if tags is not None else sys_tags()
        )

        # #. Gather the extras and dependency groups to install and set ``extras`` and
        #    ``dependency_groups`` for marker evaluation, respectively.
        #
        #    #. ``extras`` SHOULD be set to the empty set by default.
        #    #. ``dependency_groups`` SHOULD be the set created from
        #       :ref:`pylock-default-groups` by default.
        overrides = cast(
            "dict[str, str | frozenset[str]]",
            dict(
                environment or {},
                extras=frozenset(canonical_extras),
                dependency_groups=frozenset(
                    (self.default_groups or [])
                    if dependency_groups is None  # to allow selecting no group
                    else canonical_dependency_groups
                ),
            ),
        )
        env_python_full_version = _pep440_python_full_version(
            environment["python_full_version"]
            if environment
            else default_environment()["python_full_version"]
        )

        # #. Check if the metadata version specified by :ref:`pylock-lock-version` is
        #    supported; an error or warning MUST be raised as appropriate.
        # Covered by lock.validate() which is a precondition for this method.

        # #. If :ref:`pylock-requires-python` is specified, check that the environment
        #    being installed for meets the requirement; an error MUST be raised if it is
        #    not met.
        if self.requires_python and not self.requires_python.contains(
            env_python_full_version,
        ):
            raise PylockSelectError(
                f"python_full_version {env_python_full_version!r} "
                f"in provided environment does not satisfy the Python version "
                f"requirement {str(self.requires_python)!r}"
            )

        # #. If :ref:`pylock-environments` is specified, check that at least one of the
        #    environment marker expressions is satisfied; an error MUST be raised if no
        #    expression is satisfied.
        if self.environments is not None:
            requirement_env: dict[str, str | AbstractSet[str]] | None = None
            for env_marker in self.environments:
                if requirement_env is None:
                    requirement_env = prepare_environment(
                        cast("dict[str, str]", environment or {}), context="requirement"
                    )
                if env_marker.evaluate_prepared(requirement_env):
                    break
            else:
                raise PylockSelectError(
                    "Provided environment does not satisfy any of the "
                    "environments specified in the lock file"
                )

        # #. For each package listed in :ref:`pylock-packages`:
        lock_file_env: dict[str, str | AbstractSet[str]] | None = None
        selected_packages_by_name: dict[str, tuple[int, Package]] = {}
        for package_index, package in enumerate(self.packages):
            # #. If :ref:`pylock-packages-marker` is specified, check if it is
            #    satisfied;if it isn't, skip to the next package.
            if package.marker:
                if lock_file_env is None:
                    lock_file_env = prepare_environment(overrides, context="lock_file")
                if not package.marker.evaluate_prepared(lock_file_env):
                    continue

            # #. If :ref:`pylock-packages-requires-python` is specified, check if it is
            #    satisfied; an error MUST be raised if it isn't.
            if package.requires_python and not package.requires_python.contains(
                env_python_full_version,
            ):
                raise PylockSelectError(
                    f"python_full_version {env_python_full_version!r} "
                    f"in provided environment does not satisfy the Python version "
                    f"requirement {str(package.requires_python)!r} for package "
                    f"{package.name!r} at packages[{package_index}]"
                )

            # #. Check that no other conflicting instance of the package has been slated
            #    to be installed; an error about the ambiguity MUST be raised otherwise.
            if package.name in selected_packages_by_name:
                raise PylockSelectError(
                    f"Multiple packages with the name {package.name!r} are "
                    f"selected at packages[{package_index}] and "
                    f"packages[{selected_packages_by_name[package.name][0]}]"
                )

            # #. Check that the source of the package is specified appropriately (i.e.
            #    there are no conflicting sources in the package entry);
            #    an error MUST be raised if any issues are found.
            # Covered by lock.validate() which is a precondition for this method.

            # #. Add the package to the set of packages to install.
            selected_packages_by_name[package.name] = (package_index, package)

        # #. For each package to be installed:
        for package_index, package in selected_packages_by_name.values():
            # - If :ref:`pylock-packages-vcs` is set:
            if package.vcs is not None:
                yield package, package.vcs

            # - Else if :ref:`pylock-packages-directory` is set:
            elif package.directory is not None:
                yield package, package.directory

            # - Else if :ref:`pylock-packages-archive` is set:
            elif package.archive is not None:
                yield package, package.archive

            # - Else if source preference selects an available
            #   :ref:`pylock-packages-sdist`:
            elif (
                package.sdist is not None
                and prefer_sdist_predicate is not None
                and prefer_sdist_predicate(package.name)
            ):
                yield package, package.sdist

            # - Else if there are entries for :ref:`pylock-packages-wheels`:
            elif package.wheels:
                # #. Look for the appropriate wheel file based on
                #    :ref:`pylock-packages-wheels-name`; if one is not found then move
                #    on to :ref:`pylock-packages-sdist` or an error MUST be raised about
                #    a lack of source for the project.
                best_wheel = next(
                    compatible_tags_selector(
                        (wheel, parse_wheel_filename(wheel.filename)[-1])
                        for wheel in package.wheels
                    ),
                    None,
                )
                if best_wheel:
                    yield package, best_wheel
                elif package.sdist is not None:
                    yield package, package.sdist
                else:
                    raise PylockSelectError(
                        f"No wheel found matching the provided tags "
                        f"for package {package.name!r} "
                        f"at packages[{package_index}], "
                        f"and no sdist available as a fallback"
                    )

            # - Else if no :ref:`pylock-packages-wheels` file is found or
            #   :ref:`pylock-packages-sdist` is solely set:
            elif package.sdist is not None:
                yield package, package.sdist

            else:
                # Covered by lock.validate() which is a precondition for this method.
                raise NotImplementedError  # pragma: no cover
