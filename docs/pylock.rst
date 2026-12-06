Lock Files
==========

.. currentmodule:: packaging.pylock

Parse and validate `pylock.toml files <https://packaging.python.org/en/latest/specifications/pylock-toml/>`_.

.. versionadded:: 26.0

Usage
-----

.. code-block:: python

    import tomllib
    from pathlib import Path

    from packaging.pylock import Package, PackageWheel, Pylock, is_valid_pylock_path
    from packaging.utils import NormalizedName
    from packaging.version import Version

    # validate a pylock file name
    assert is_valid_pylock_path(Path("pylock.example.toml"))

    # parse and validate pylock file
    toml_dict = tomllib.loads(Path("pylock.toml").read_text(encoding="utf-8"))
    pylock = Pylock.from_dict(toml_dict)
    # the resulting pylock object is validated against the specification,
    # else a PylockValidationError is raised

    # generate a pylock file
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        packages=[
            Package(
                name=NormalizedName("example-package"),
                version=Version("1.0.0"),
                wheels=[
                    PackageWheel(
                        url="https://example.com/example_package-1.0.0-py3-none-any.whl",
                        hashes={"sha256": "0fd.."},
                    )
                ],
            )
        ],
    )
    toml_dict = pylock.to_dict()
    # use a third-party library to serialize to TOML

    # you can validate a manually constructed Pylock class
    pylock.validate()

    # select packages to install for the current environment
    for package, artifact in pylock.select():
        print(f"Install {package.name} from {artifact}")

Validation
----------

:meth:`Pylock.from_dict` and :meth:`Pylock.validate` check the structure of
the lock file against the specification. Required fields must be present,
fields must have the expected types, package and extra names must be
normalized, and versions, specifiers and markers must parse. Each package
must have exactly one source: distribution files (``sdist`` or ``wheels``),
or one of ``vcs``, ``directory`` or ``archive``. Wheel and sdist filenames
must be parseable (see :func:`~packaging.utils.parse_wheel_filename` and
:func:`~packaging.utils.parse_sdist_filename`) and match the package name
and version.

Validation stops at the structure. URL and path fields, including
``packages.index``, are stored as-is. They are not checked to be valid URLs
or paths, and relative paths are not resolved against the location of the
lock file. A wheel or sdist entry with no ``name`` takes its filename from
the last component of its ``path`` or ``url``; nothing else is read from
these fields. ``hashes`` tables must be non-empty and their values must be
strings, but algorithm names and digest formats are not checked. Nothing is
downloaded, so checking hashes and sizes against the actual artifacts is up
to the caller.

Approving targets
-----------------

.. versionadded:: 26.5

:meth:`Pylock.approve_targets` records the wheel selection of a lock file
for one or more named targets and authenticates each record with a secret
key. A target is an ``(environment, tags)`` pair: the selection is computed
as with :meth:`Pylock.select` (with default extras and dependency groups),
and every selected artifact must be a wheel with a ``sha256`` hash of 64
lowercase hexadecimal characters. The target input and the mapping of
canonical package names to the selected ``(filename, sha256)`` pair are
frozen into the approval.

:meth:`Pylock.to_dict` with *approval_target* exports the approval of a
single target; the dictionary carries the shared ``approval_id`` of the
batch and an opaque proof, and none of the other targets. It round-trips
through TOML, and :meth:`Pylock.from_dict` with *approval_key* verifies the
proof and restores the approved lock; a missing key or any change to the
target name, target input, artifact mapping or approval id is rejected.

:meth:`Pylock.select` with *approved_plan* and *approval_target* then
selects the approved wheels from a (possibly newer) valid lock file. The
applicable packages are recomputed with the recorded target input and must
be the same set as at approval time. Each package is paired with the
approved wheel, which must still be present in the package entry, be
compatible with the recorded tags, and match the approved filename and
digest; a better ranked candidate cannot replace it, and there is no
sdist fallback. All failures raise :class:`PylockSelectError` and produce
no partial results.

.. code-block:: python

    import tomllib
    from pathlib import Path

    from packaging.pylock import Pylock
    from packaging.tags import Tag

    key = ...  # 32 secret bytes, kept by the approver

    # the target to approve for: a marker environment and supported tags
    environment = {
        "implementation_name": "cpython",
        "implementation_version": "3.12.12",
        "os_name": "posix",
        "platform_machine": "x86_64",
        "platform_release": "6.8.0-100-generic",
        "platform_system": "Linux",
        "platform_version": "#100-Ubuntu SMP PREEMPT_DYNAMIC",
        "python_full_version": "3.12.12",
        "platform_python_implementation": "CPython",
        "python_version": "3.12",
        "sys_platform": "linux",
    }
    tags = [
        Tag("cp312", "cp312", "manylinux_2_17_x86_64"),
        Tag("py3", "none", "any"),
    ]

    # approve the wheel selection of the lock file for the target;
    # this uses tests/pylock/pylock.spec-example.toml from the repository
    lock = Pylock.from_dict(
        tomllib.loads(Path("pylock.spec-example.toml").read_text(encoding="utf-8"))
    )
    approved = lock.approve_targets({"cp312-linux": (environment, tags)}, key=key)

    # export the approval of the target; no key is needed to export
    approved_dict = approved.to_dict(approval_target="cp312-linux")
    # ... serialize approved_dict to TOML and ship it ...

    # later, restore and verify the approval with the key
    approved_lock = Pylock.from_dict(approved_dict, approval_key=key)

    # select the approved wheels from the lock file in use
    current_lock = Pylock.from_dict(
        tomllib.loads(Path("pylock.toml").read_text(encoding="utf-8"))
    )
    for package, wheel in current_lock.select(
        approved_plan=approved_lock, approval_target="cp312-linux"
    ):
        print(f"Install {package.name} from {wheel.filename}")

Reference
---------

.. automodule:: packaging.pylock
    :members:
    :exclude-members: __init__, __new__
