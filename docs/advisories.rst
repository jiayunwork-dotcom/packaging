Advisory Policies
=================

.. currentmodule:: packaging.advisories

An :class:`AdvisoryPolicy` records, per distribution package, which versions
each security advisory affects, and which affected versions have been waived.
Dependencies are then checked against the policy to find the versions they
accept that are affected and not waived.

.. versionadded:: 26.5

Recording advisories
--------------------

:meth:`AdvisoryPolicy.set_affected` declares or replaces the affected range
of an advisory. Package names are compared by their normalized form, advisory
identifiers are non-empty strings that are independent per package, and the
spec is :class:`~packaging.specifiers.SpecifierSet` text where the empty
string matches every version, ``===`` is not allowed, and pre-releases count.
Passing ``None`` withdraws the advisory:

.. doctest::

    >>> from packaging.advisories import AdvisoryPolicy
    >>> policy = AdvisoryPolicy()
    >>> policy.set_affected("requests", "CVE-2024-0001", ">=2.0,<2.31")
    >>> policy.set_affected("Requests", "CVE-2024-0002", "<2.5")  # same package
    >>> policy.set_affected("requests", "CVE-2024-0002", None)  # withdraw it

Waiving affected versions
-------------------------

:meth:`AdvisoryPolicy.waive` sets or replaces the waiver of an existing
advisory. The waiver covers the requested versions that are affected when it
is granted, and it applies to queries made before its ``until`` expiry. A
waiver can never grow: when an advisory's affected range is revised, a
version stays waived only if it was affected at the grant and through every
revision since, so re-adding a dropped version — or re-issuing a withdrawn
advisory — does not restore old waivers:

.. doctest::

    >>> policy.set_affected("requests", "CVE-2024-0001", ">=2.0,<2.5")
    >>> policy.waive("requests", "CVE-2024-0001", "<2.2", until=1_800_000_000)
    >>> # Widening the advisory later does not widen the waiver
    >>> policy.set_affected("requests", "CVE-2024-0001", ">=2.0,<2.6")

Querying exposures
------------------

:meth:`packaging.requirements.Requirement.exposure` reports, for one
dependency, the non-empty :class:`~packaging.ranges.VersionRange` of versions
it accepts that are currently affected and not waived, per advisory. The
``at`` argument only governs waiver expiry; the affected versions always
come from the current advisory:

.. doctest::

    >>> from packaging.requirements import Requirement
    >>> req = Requirement("requests>=2.1")
    >>> req.exposure(policy, environment={}, at=1_700_000_000)
    {'CVE-2024-0001': <VersionRange '[2.2.dev0, 2.6.dev0)' pre=True>}
    >>> req.exposure(policy, environment={}, at=1_900_000_000)  # waiver expired
    {'CVE-2024-0001': <VersionRange '[2.1, 2.6.dev0)' pre=True>}

:meth:`packaging.metadata.Metadata.exposures` does the same for every
``Requires-Dist`` entry of a distribution, keyed by normalized package name.
Requirements whose marker does not hold are skipped (the marker's ``extra``
is the empty string), and same-name requirements are intersected first:

.. doctest::

    >>> from packaging.metadata import Metadata
    >>> text = (
    ...     "Metadata-Version: 2.1\n"
    ...     "Name: demo\n"
    ...     "Version: 1.0\n"
    ...     "Requires-Dist: requests>=2.0,<2.31\n"
    ...     "Requires-Dist: urllib3<2\n"
    ... )
    >>> metadata = Metadata.from_email(text)
    >>> metadata.exposures(policy, environment={}, at=1_700_000_000)
    {'requests': {'CVE-2024-0001': <VersionRange '[2.2.dev0, 2.6.dev0)' pre=True>}}

Effective requirements with a URL or a ``===`` specifier name no version set
and raise :exc:`ValueError`, as do invalid arguments and waivers for
advisories that were never recorded.

Reference
---------

.. automodule:: packaging.advisories
    :members:
