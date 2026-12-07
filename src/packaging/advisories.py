# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.
"""Security-advisory policies: affected-version records and waivers.

An :class:`AdvisoryPolicy` records, per distribution package, which versions
each advisory affects and which affected versions have been waived. Query a
policy with :meth:`packaging.requirements.Requirement.exposure` for a single
dependency, or with :meth:`packaging.metadata.Metadata.exposures` for every
``Requires-Dist`` entry of a distribution.

.. testsetup::

    from packaging.advisories import AdvisoryPolicy
    from packaging.requirements import Requirement

A waiver never outgrows the advisory revisions it has seen: a version stays
waived only while it remains affected from the waiver's grant through every
later revision. Widening an advisory therefore never widens an old waiver,
and re-adding a dropped version (or re-issuing a withdrawn advisory) does
not restore one.

>>> policy = AdvisoryPolicy()
>>> policy.set_affected("requests", "CVE-2024-0001", ">=2.0,<2.5")
>>> policy.waive("requests", "CVE-2024-0001", "<2.2", until=1_800_000_000)
>>> Requirement("requests>=2.1").exposure(policy, environment={}, at=1_700_000_000)
{'CVE-2024-0001': <VersionRange '[2.2.dev0, 2.5.dev0)' pre=True>}

A revision replaces the affected range and shrinks outstanding waivers to
the versions that stayed affected:

>>> policy.set_affected("requests", "CVE-2024-0001", ">=2.0,<2.4")
>>> Requirement("requests>=2.1").exposure(policy, environment={}, at=1_700_000_000)
{'CVE-2024-0001': <VersionRange '[2.2.dev0, 2.4.dev0)' pre=True>}

Once the waiver expires (``at`` is no longer below ``until``), the whole
affected range is exposed again:

>>> Requirement("requests>=2.1").exposure(policy, environment={}, at=1_900_000_000)
{'CVE-2024-0001': <VersionRange '[2.1, 2.4.dev0)' pre=True>}

.. versionadded:: 26.5
"""

from __future__ import annotations

__lazy_modules__ = {
    "collections.abc",
    f"{__spec__.parent}.markers",
    f"{__spec__.parent}.specifiers",
    f"{__spec__.parent}.utils",
}

from collections.abc import Mapping
from typing import TYPE_CHECKING, cast

from .markers import default_environment
from .specifiers import SpecifierSet
from .utils import canonicalize_name

if TYPE_CHECKING:
    from .ranges import VersionRange
    from .utils import NormalizedName

__all__ = ["AdvisoryPolicy"]


def __dir__() -> list[str]:
    return __all__


def _normalize_name(name: str) -> NormalizedName:
    """Validate *name* as a distribution name and return its normalized form."""
    if not isinstance(name, str):
        raise ValueError(f"expected a package name string, got {type(name).__name__}")
    # InvalidName is a ValueError.
    return canonicalize_name(name, validate=True)


def _check_advisory(advisory: str) -> None:
    if not isinstance(advisory, str) or not advisory:
        raise ValueError(f"advisory must be a non-empty string, got {advisory!r}")


def _check_seconds(value: int, parameter: str) -> None:
    """Validate an ``at``/``until`` timestamp: a non-bool, non-negative int."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(
            f"{parameter} must be a non-negative integer number of seconds, "
            f"got {value!r}"
        )


def _check_policy(policy: object) -> AdvisoryPolicy:
    if not isinstance(policy, AdvisoryPolicy):
        raise ValueError(
            f"policy must be an AdvisoryPolicy, got {type(policy).__name__}"
        )
    return policy


def _affected_range(spec: str) -> VersionRange:
    """Parse advisory spec text into a pre-release-counting range.

    The empty string matches every version; ``===`` specifiers are rejected
    because they name strings, not version sets.
    """
    if not isinstance(spec, str):
        raise ValueError(f"spec must be specifier set text, got {type(spec).__name__}")
    # InvalidSpecifier is a ValueError.
    specifier_set = SpecifierSet(spec, prereleases=True)
    if specifier_set._has_arbitrary:
        raise ValueError(f"=== specifiers are not allowed in a spec: {spec!r}")
    return specifier_set.to_range()


def _query_environment(environment: Mapping[str, str] | None) -> dict[str, str]:
    """Resolve the marker environment for an exposure query.

    String fields are filled in from :func:`~packaging.markers.default_environment`
    and overridden from *environment*; the marker's ``extra`` is always the
    empty string.
    """
    if environment is None:
        overrides: Mapping[str, str] = {}
    elif isinstance(environment, Mapping):
        overrides = environment
    else:
        raise ValueError(
            f"environment must be a mapping of marker names to strings, "
            f"got {type(environment).__name__}"
        )

    resolved = cast("dict[str, str]", default_environment())
    for key, value in overrides.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ValueError("environment must map marker names to strings")
        resolved[key] = value
    resolved["extra"] = ""
    return resolved


class _Waiver:
    """One advisory waiver: the versions it still covers and its expiry."""

    __slots__ = ("covered", "until")

    def __init__(self, covered: VersionRange, until: int) -> None:
        #: Versions the waiver covers: the requested range intersected with
        #: every affected range from the grant through the latest revision.
        self.covered = covered
        #: Expiry in seconds; the waiver applies to queries with ``at < until``.
        self.until = until


class _AdvisoryRecord:
    """The current affected range of one advisory and its waiver, if any."""

    __slots__ = ("affected", "waiver")

    def __init__(self, affected: VersionRange) -> None:
        self.affected = affected
        self.waiver: _Waiver | None = None


class AdvisoryPolicy:
    """Record advisory affected ranges and waivers, per package.

    Package names are validated as distribution names and compared by their
    normalized form. Advisory identifiers are non-empty strings, independent
    per package: one identifier tracks different advisories on different
    packages. Affected and waiver specs are
    :class:`~packaging.specifiers.SpecifierSet` text where the empty string
    matches every version, ``===`` is not allowed, and pre-releases count.

    >>> policy = AdvisoryPolicy()
    >>> policy.set_affected("zope.interface", "CVE-2024-1000", ">=3.5,<4.2")
    >>> policy.waive("zope-interface", "CVE-2024-1000", "<4.0", until=1_000)
    >>> policy.set_affected("zope-interface", "CVE-2024-1000", None)  # withdraw
    >>> policy.waive("zope-interface", "CVE-2024-1000", "<4.0", until=1_000)
    Traceback (most recent call last):
    ...
    ValueError: no advisory 'CVE-2024-1000' recorded for 'zope-interface'

    .. versionadded:: 26.5
    """

    def __init__(self) -> None:
        self._records: dict[NormalizedName, dict[str, _AdvisoryRecord]] = {}

    def set_affected(self, name: str, advisory: str, spec: str | None) -> None:
        """Replace the affected range of an advisory, or withdraw it.

        :param name: the distribution package the advisory applies to.
        :param advisory: the advisory identifier, a non-empty string.
        :param spec: the affected versions as
            :class:`~packaging.specifiers.SpecifierSet` text, or ``None`` to
            withdraw the advisory. Withdrawing drops the advisory's waiver;
            withdrawing an unknown advisory does nothing.

        A revision cannot grow an existing waiver: a version stays waived
        only while it remains affected from the waiver's grant through every
        revision, so a version that leaves the affected range and is later
        re-added does not become waived again.

        :raises ValueError: if *name* is not a valid distribution name,
            *advisory* is empty, or *spec* is invalid (including any ``===``
            specifier). A failed update leaves the policy unchanged.

        >>> policy = AdvisoryPolicy()
        >>> policy.set_affected("PasteDeploy", "CVE-2024-2000", ">=1.0")
        >>> policy.set_affected("pastedeploy", "CVE-2024-2000", ">=2.0")
        >>> Requirement("PasteDeploy>=1.0").exposure(policy, environment={}, at=0)
        {'CVE-2024-2000': <VersionRange '[2.0, +inf)' pre=True>}
        """
        normalized = _normalize_name(name)
        _check_advisory(advisory)

        if spec is None:
            # Withdraw: drop the advisory and its waiver, so a later
            # re-issue starts without the old waiver.
            records = self._records.get(normalized)
            if records is not None:
                records.pop(advisory, None)
                if not records:
                    del self._records[normalized]
            return

        # Parse before mutating, so a failed update leaves the policy unchanged.
        affected = _affected_range(spec)

        records = self._records.setdefault(normalized, {})
        record = records.get(advisory)
        if record is None:
            records[advisory] = _AdvisoryRecord(affected)
            return

        record.affected = affected
        if record.waiver is not None:
            # A revision can only shrink an old waiver: versions must have
            # stayed affected from the grant through every revision.
            record.waiver.covered = record.waiver.covered.intersection(affected)

    def waive(self, name: str, advisory: str, spec: str, *, until: int) -> None:
        """Set or replace the waiver of an existing advisory.

        The waiver covers the versions of *spec* that are affected when it
        is granted; later :meth:`set_affected` revisions can only shrink
        that coverage. It applies to queries whose *at* is less than
        *until*; *until* only governs expiry, while the affected versions
        always come from the current advisory.

        :param name: the distribution package the advisory applies to.
        :param advisory: the advisory identifier, a non-empty string.
        :param spec: the versions to waive, as
            :class:`~packaging.specifiers.SpecifierSet` text.
        :param until: the waiver's expiry, in seconds; a non-boolean,
            non-negative integer.
        :raises ValueError: if an argument is invalid or no advisory
            *advisory* is recorded for *name*. A failed update leaves the
            policy unchanged.

        >>> policy = AdvisoryPolicy()
        >>> policy.set_affected("pkginfo", "CVE-2024-3000", "<2.0")
        >>> policy.waive("pkginfo", "CVE-2024-3000", "<1.0", until=100)
        >>> Requirement("pkginfo").exposure(policy, environment={}, at=50)
        {'CVE-2024-3000': <VersionRange '[1.0.dev0, 2.0.dev0)' pre=True>}
        >>> Requirement("pkginfo").exposure(policy, environment={}, at=100)
        {'CVE-2024-3000': <VersionRange '(-inf, 2.0.dev0)' pre=True>}
        """
        normalized = _normalize_name(name)
        _check_advisory(advisory)
        _check_seconds(until, "until")
        # Parse before mutating, so a failed update leaves the policy unchanged.
        waived = _affected_range(spec)

        record = self._records.get(normalized, {}).get(advisory)
        if record is None:
            raise ValueError(f"no advisory {advisory!r} recorded for {normalized!r}")

        # The grant baseline is the current affected range; a replacement
        # waiver starts a fresh grant and does not inherit old coverage.
        record.waiver = _Waiver(waived.intersection(record.affected), until)

    def _exposure(
        self, name: NormalizedName, accepted: VersionRange, at: int
    ) -> dict[str, VersionRange]:
        """The un-waived affected ranges of *accepted* versions, per advisory.

        Friend of :meth:`packaging.requirements.Requirement.exposure` and
        :meth:`packaging.metadata.Metadata.exposures`. *accepted* must carry
        the same pre-release policy as the recorded ranges (``True``).
        """
        records = self._records.get(name)
        if not records:
            return {}

        exposed: dict[str, VersionRange] = {}
        for advisory, record in records.items():
            pending = accepted.intersection(record.affected)
            waiver = record.waiver
            if waiver is not None and at < waiver.until:
                pending = pending.difference(waiver.covered)
            if not pending.is_empty:
                exposed[advisory] = pending
        return exposed
