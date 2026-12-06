from __future__ import annotations

import copy
import dataclasses
import pickle
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest
import tomli_w

from packaging.markers import Marker
from packaging.pylock import (
    Package,
    PackageDirectory,
    PackageSdist,
    PackageWheel,
    Pylock,
    PylockSelectError,
    PylockValidationError,
)
from packaging.tags import Tag
from packaging.utils import NormalizedName
from packaging.version import Version

from .test_pylock_select import _py312_linux

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

if TYPE_CHECKING:
    from collections.abc import Callable

    from packaging.markers import Environment

KEY = b"k" * 32
OTHER_KEY = b"x" * 32

SPEC_EXAMPLE = Path(__file__).parent / "pylock" / "pylock.spec-example.toml"

SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64


def _spec_example_lock() -> Pylock:
    return Pylock.from_dict(tomllib.loads(SPEC_EXAMPLE.read_text()))


def _profile() -> tuple[Environment, list[Tag]]:
    environment = cast("Environment", dict(_py312_linux.environment))
    return (environment, list(_py312_linux.tags))


_ENVIRONMENT_WITH_INT_KEY: dict[Any, Any] = {**_py312_linux.environment, 1: "x"}


def _wheel(filename: str, sha256: str = SHA_A) -> PackageWheel:
    return PackageWheel(
        name=filename,
        url=f"https://example.com/{filename}",
        hashes={"sha256": sha256},
    )


def _sdist(filename: str, sha256: str = SHA_A) -> PackageSdist:
    return PackageSdist(
        name=filename,
        url=f"https://example.com/{filename}",
        hashes={"sha256": sha256},
    )


def _lock(packages: list[Package], environments: list[Marker] | None = None) -> Pylock:
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="test",
        packages=packages,
        environments=environments,
    )
    pylock.validate()
    return pylock


def _wheel_package(
    name: str,
    filenames: list[str],
    sha256: str = SHA_A,
    sdist: PackageSdist | None = None,
) -> Package:
    return Package(
        name=NormalizedName(name),
        version=Version("1.0"),
        wheels=[_wheel(filename, sha256) for filename in filenames],
        sdist=sdist,
    )


@pytest.fixture
def approved_spec_lock() -> Pylock:
    return _spec_example_lock().approve_targets({"linux-cp312": _profile()}, key=KEY)


@pytest.fixture
def exported_spec_dict(approved_spec_lock: Pylock) -> dict[str, Any]:
    exported = approved_spec_lock.to_dict(approval_target="linux-cp312")
    # The exported dictionary must round-trip through TOML.
    return tomllib.loads(tomli_w.dumps(exported))


class TestApproveTargets:
    def test_approve_and_select_roundtrip(self) -> None:
        lock = _spec_example_lock()
        approved = lock.approve_targets({"linux-cp312": _profile()}, key=KEY)
        exported = approved.to_dict(approval_target="linux-cp312")
        restored = Pylock.from_dict(
            tomllib.loads(tomli_w.dumps(exported)), approval_key=KEY
        )
        selected = cast(
            "list[tuple[Package, PackageWheel]]",
            list(lock.select(approved_plan=restored, approval_target="linux-cp312")),
        )
        assert [package.name for package, _ in selected] == [
            "attrs",
            "cattrs",
            "numpy",
        ]
        assert [dist.filename for _, dist in selected] == [
            "attrs-25.1.0-py3-none-any.whl",
            "cattrs-24.1.2-py3-none-any.whl",
            "numpy-2.2.3-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
        ]
        assert all(isinstance(dist, PackageWheel) for _, dist in selected)

    def test_approve_matches_normal_select(self) -> None:
        lock = _spec_example_lock()
        approved = lock.approve_targets({"linux-cp312": _profile()}, key=KEY)
        selected = cast(
            "list[tuple[Package, PackageWheel]]",
            list(lock.select(approved_plan=approved, approval_target="linux-cp312")),
        )
        normal = cast(
            "list[tuple[Package, PackageWheel]]",
            list(
                lock.select(
                    environment=_py312_linux.environment, tags=_py312_linux.tags
                )
            ),
        )
        assert [(p.name, d.filename) for p, d in selected] == [
            (p.name, d.filename) for p, d in normal
        ]

    def test_approval_id_shared_within_batch_and_unique_across_calls(self) -> None:
        lock = _spec_example_lock()
        approved = lock.approve_targets({"t1": _profile(), "t2": _profile()}, key=KEY)
        assert approved.approvals is not None
        ids = {target.approval_id for target in approved.approvals.values()}
        assert len(ids) == 1
        other = lock.approve_targets({"t1": _profile()}, key=KEY)
        assert other.approvals is not None
        assert other.approvals["t1"].approval_id not in ids

    def test_original_lock_is_not_modified(self) -> None:
        lock = _spec_example_lock()
        lock.approve_targets({"t": _profile()}, key=KEY)
        assert lock.approvals is None
        assert "approval" not in lock.to_dict()

    @pytest.mark.parametrize("profiles", [{}, [], "x", None])
    def test_profiles_must_be_a_non_empty_mapping(self, profiles: Any) -> None:  # noqa: ANN401
        with pytest.raises(PylockSelectError, match="non-empty mapping"):
            _spec_example_lock().approve_targets(profiles, key=KEY)

    @pytest.mark.parametrize("target", ["", 1, None, ("t",)])
    def test_target_names_must_be_non_empty_strings(self, target: Any) -> None:  # noqa: ANN401
        with pytest.raises(PylockSelectError, match="non-empty strings"):
            _spec_example_lock().approve_targets({target: _profile()}, key=KEY)

    @pytest.mark.parametrize(
        "profile",
        [
            (_py312_linux.environment,),
            (_py312_linux.environment, _py312_linux.tags, "extra"),
            "abc",
            1,
            None,
        ],
    )
    def test_profile_must_be_a_pair(self, profile: Any) -> None:  # noqa: ANN401
        with pytest.raises(PylockSelectError, match="pair"):
            _spec_example_lock().approve_targets({"t": profile}, key=KEY)

    @pytest.mark.parametrize(
        "environment",
        [
            "not-a-mapping",
            {**_py312_linux.environment, "extra_key": "x"},
            {k: v for k, v in _py312_linux.environment.items() if k != "os_name"},
            {**_py312_linux.environment, "os_name": 1},
            _ENVIRONMENT_WITH_INT_KEY,
        ],
    )
    def test_environment_validation(self, environment: Any) -> None:  # noqa: ANN401
        with pytest.raises(PylockSelectError, match=r"[Ee]nvironment"):
            _spec_example_lock().approve_targets(
                {"t": (environment, _py312_linux.tags)}, key=KEY
            )

    @pytest.mark.parametrize(
        "tags",
        [
            [],
            "py3-none-any",
            ["py3-none-any"],
            [Tag("py3", "none", "any"), "py3-none-any"],
            None,
        ],
    )
    def test_tags_validation(self, tags: Any) -> None:  # noqa: ANN401
        with pytest.raises(PylockSelectError, match=r"[Tt]ag"):
            _spec_example_lock().approve_targets(
                {"t": (_py312_linux.environment, tags)}, key=KEY
            )

    @pytest.mark.parametrize("key", [b"short", b"k" * 31, b"k" * 33, "k" * 32, 1])
    def test_key_must_be_32_bytes(self, key: Any) -> None:  # noqa: ANN401
        with pytest.raises(PylockSelectError, match="32 bytes"):
            _spec_example_lock().approve_targets({"t": _profile()}, key=key)

    def test_sdist_only_package_cannot_be_approved(self) -> None:
        lock = _lock(
            [
                Package(
                    name=NormalizedName("foo"),
                    version=Version("1.0"),
                    sdist=_sdist("foo-1.0.tar.gz"),
                )
            ]
        )
        with pytest.raises(PylockSelectError, match="only wheels can be approved"):
            lock.approve_targets({"t": _profile()}, key=KEY)

    def test_direct_package_cannot_be_approved(self) -> None:
        lock = _lock(
            [
                Package(
                    name=NormalizedName("foo"),
                    directory=PackageDirectory(path="./foo"),
                )
            ]
        )
        with pytest.raises(PylockSelectError, match="only wheels can be approved"):
            lock.approve_targets({"t": _profile()}, key=KEY)

    def test_sdist_fallback_cannot_be_approved(self) -> None:
        # The wheel is not compatible with the target tags, so the selection
        # falls back to the sdist, which cannot be approved.
        lock = _lock(
            [
                _wheel_package(
                    "foo",
                    ["foo-1.0-py5-none-any.whl"],
                    sdist=_sdist("foo-1.0.tar.gz"),
                )
            ]
        )
        with pytest.raises(PylockSelectError, match="only wheels can be approved"):
            lock.approve_targets({"t": _profile()}, key=KEY)

    @pytest.mark.parametrize("sha256", ["A" * 64, "a" * 63, "a" * 65, "g" * 64, ""])
    def test_wheel_sha256_must_be_64_lowercase_hex(self, sha256: Any) -> None:  # noqa: ANN401
        lock = _lock([_wheel_package("foo", ["foo-1.0-py3-none-any.whl"], sha256)])
        with pytest.raises(PylockSelectError, match="sha256"):
            lock.approve_targets({"t": _profile()}, key=KEY)

    def test_wheel_without_sha256_cannot_be_approved(self) -> None:
        lock = _lock(
            [
                Package(
                    name=NormalizedName("foo"),
                    version=Version("1.0"),
                    wheels=[
                        PackageWheel(
                            name="foo-1.0-py3-none-any.whl",
                            url="https://example.com/foo-1.0-py3-none-any.whl",
                            hashes={"sha512": "a" * 128},
                        )
                    ],
                )
            ]
        )
        with pytest.raises(PylockSelectError, match="sha256"):
            lock.approve_targets({"t": _profile()}, key=KEY)

    def test_unsatisfied_lock_environments(self) -> None:
        lock = _lock(
            [_wheel_package("foo", ["foo-1.0-py3-none-any.whl"])],
            environments=[Marker('sys_platform == "win32"')],
        )
        with pytest.raises(PylockSelectError, match="environments"):
            lock.approve_targets({"t": _profile()}, key=KEY)


class TestApprovalExport:
    def test_to_dict_without_target_has_no_approval_data(self) -> None:
        approved = _spec_example_lock().approve_targets(
            {"t1": _profile(), "t2": _profile()}, key=KEY
        )
        exported = approved.to_dict()
        assert "approval" not in exported
        # ... and the plain export still validates.
        Pylock.from_dict(exported)
        approved.validate()

    def test_to_dict_unknown_target(self) -> None:
        approved = _spec_example_lock().approve_targets({"t": _profile()}, key=KEY)
        with pytest.raises(PylockValidationError, match="No approval for target"):
            approved.to_dict(approval_target="unknown")

    def test_to_dict_target_on_unapproved_lock(self) -> None:
        with pytest.raises(PylockValidationError, match="No approval for target"):
            _spec_example_lock().to_dict(approval_target="t")

    @pytest.mark.parametrize("target", ["", 1])
    def test_to_dict_invalid_target(self, target: Any) -> None:  # noqa: ANN401
        approved = _spec_example_lock().approve_targets({"t": _profile()}, key=KEY)
        with pytest.raises(PylockValidationError):
            approved.to_dict(approval_target=target)

    def test_exported_dict_contains_only_the_exported_target(self) -> None:
        approved = _spec_example_lock().approve_targets(
            {"alpha": _profile(), "beta": _profile()}, key=KEY
        )
        exported = approved.to_dict(approval_target="alpha")
        toml_text = tomli_w.dumps(exported)
        assert exported["approval"]["target"] == "alpha"
        assert "beta" not in toml_text

    def test_exported_dict_carries_approval_id(self) -> None:
        approved = _spec_example_lock().approve_targets(
            {"t1": _profile(), "t2": _profile()}, key=KEY
        )
        assert approved.approvals is not None
        approval_id = approved.approvals["t1"].approval_id
        for target in ("t1", "t2"):
            exported = approved.to_dict(approval_target=target)
            assert exported["approval"]["id"] == approval_id

    def test_exported_dict_toml_roundtrip(
        self, exported_spec_dict: dict[str, Any]
    ) -> None:
        assert exported_spec_dict["approval"]["target"] == "linux-cp312"
        assert exported_spec_dict["approval"]["packages"]["attrs"] == [
            "attrs-25.1.0-py3-none-any.whl",
            "c75a69e28a550a7e93789579c22aa26b0f5b83b75dc4e08fe092980051e1090a",
        ]


class TestApprovalImport:
    def test_from_dict_restores_only_the_exported_target(self) -> None:
        lock = _spec_example_lock()
        approved = lock.approve_targets(
            {"alpha": _profile(), "beta": _profile()}, key=KEY
        )
        exported = approved.to_dict(approval_target="alpha")
        restored = Pylock.from_dict(
            tomllib.loads(tomli_w.dumps(exported)), approval_key=KEY
        )
        assert restored.approvals is not None
        assert list(restored.approvals) == ["alpha"]
        with pytest.raises(PylockSelectError, match="no approval for target"):
            list(lock.select(approved_plan=restored, approval_target="beta"))

    def test_from_dict_without_approval_data_ignores_key(self) -> None:
        lock_dict = _spec_example_lock().to_dict()
        lock = Pylock.from_dict(lock_dict, approval_key=KEY)
        assert lock.approvals is None

    def test_from_dict_missing_key(self, exported_spec_dict: dict[str, Any]) -> None:
        with pytest.raises(PylockValidationError, match="approval_key"):
            Pylock.from_dict(exported_spec_dict)

    @pytest.mark.parametrize("key", [b"short", "k" * 32, None])
    def test_from_dict_invalid_key(
        self,
        exported_spec_dict: dict[str, Any],
        key: Any,  # noqa: ANN401
    ) -> None:
        with pytest.raises(PylockValidationError):
            Pylock.from_dict(exported_spec_dict, approval_key=key)

    def test_from_dict_wrong_key(self, exported_spec_dict: dict[str, Any]) -> None:
        with pytest.raises(PylockValidationError, match="proof"):
            Pylock.from_dict(exported_spec_dict, approval_key=OTHER_KEY)

    @pytest.mark.parametrize(
        "mutate",
        [
            lambda d: d["approval"].update(target="renamed"),
            lambda d: d["approval"].update(id="0" * 32),
            lambda d: d["approval"].update(proof="0" * 64),
            lambda d: d["approval"]["environment"].update(os_name="nt"),
            lambda d: d["approval"]["tags"].append(["py3", "none", "any"]),
            lambda d: d["approval"]["tags"].pop(0),
            lambda d: d["approval"]["packages"].update(
                attrs=["attrs-25.1.0-py3-none-any.whl", "0" * 64]
            ),
            lambda d: d["approval"]["packages"].update(
                attrs=[
                    "attrs-26.0-py3-none-any.whl",
                    *d["approval"]["packages"]["attrs"][1:],
                ]
            ),
            lambda d: d["approval"]["packages"].pop("attrs"),
        ],
        ids=[
            "target-name",
            "approval-id",
            "proof",
            "environment-value",
            "tags-added",
            "tags-removed",
            "artifact-sha256",
            "artifact-filename",
            "artifact-removed",
        ],
    )
    def test_from_dict_tampering_rejected(
        self,
        exported_spec_dict: dict[str, Any],
        mutate: Callable[[dict[str, Any]], None],
    ) -> None:
        tampered = copy.deepcopy(exported_spec_dict)
        mutate(tampered)
        with pytest.raises(PylockValidationError):
            Pylock.from_dict(tampered, approval_key=KEY)

    @pytest.mark.parametrize(
        ("mutate", "match"),
        [
            (lambda d: d.update(approval="not-a-table"), "Unexpected type str"),
            (lambda d: d["approval"].pop("id"), "Missing required value"),
            (lambda d: d["approval"].pop("target"), "Missing required value"),
            (lambda d: d["approval"].pop("environment"), "Missing required value"),
            (lambda d: d["approval"].pop("tags"), "Missing required value"),
            (lambda d: d["approval"].pop("packages"), "Missing required value"),
            (lambda d: d["approval"].pop("proof"), "Missing required value"),
            (lambda d: d["approval"].update(target=""), "non-empty string"),
            (
                lambda d: d["approval"]["environment"].pop("os_name"),
                "default_environment",
            ),
            (lambda d: d["approval"].update(tags=[]), "non-empty sequence"),
            (
                lambda d: d["approval"].update(tags=[["py3", "none"]]),
                "triples",
            ),
            (
                lambda d: d["approval"]["packages"].update(attrs="not-a-pair"),
                "pairs",
            ),
            (
                lambda d: d["approval"]["packages"].update(
                    attrs=["attrs-25.1.0-py3-none-any.whl", "A" * 64]
                ),
                "lowercase hexadecimal",
            ),
            (
                lambda d: d["approval"]["packages"].update(
                    attrs=["not-a-wheel", "a" * 64]
                ),
                "Invalid wheel filename",
            ),
            (
                lambda d: d["approval"]["packages"].update(
                    attrs=["cattrs-24.1.2-py3-none-any.whl", "a" * 64]
                ),
                "not consistent",
            ),
        ],
        ids=[
            "approval-not-a-table",
            "missing-id",
            "missing-target",
            "missing-environment",
            "missing-tags",
            "missing-packages",
            "missing-proof",
            "empty-target",
            "environment-missing-key",
            "tags-empty",
            "tag-not-a-triple",
            "artifact-not-a-pair",
            "artifact-sha256-uppercase",
            "artifact-filename-invalid",
            "artifact-filename-name-mismatch",
        ],
    )
    def test_from_dict_invalid_approval_data(
        self,
        exported_spec_dict: dict[str, Any],
        mutate: Callable[[dict[str, Any]], None],
        match: str,
    ) -> None:
        tampered = copy.deepcopy(exported_spec_dict)
        mutate(tampered)
        with pytest.raises(PylockValidationError, match=match):
            Pylock.from_dict(tampered, approval_key=KEY)

    def test_restored_lock_validates(self, exported_spec_dict: dict[str, Any]) -> None:
        restored = Pylock.from_dict(exported_spec_dict, approval_key=KEY)
        restored.validate()
        assert "approval" not in restored.to_dict()

    def test_approved_lock_pickle_roundtrip(self) -> None:
        approved = _spec_example_lock().approve_targets({"t": _profile()}, key=KEY)
        assert pickle.loads(pickle.dumps(approved)) == approved
        assert copy.deepcopy(approved) == approved


class TestSelectApproved:
    def _approved_lock(self) -> Pylock:
        lock = _lock(
            [
                _wheel_package("foo", ["foo-1.0-py3-none-any.whl"], SHA_A),
                _wheel_package("bar", ["bar-1.0-py3-none-any.whl"], SHA_B),
            ]
        )
        return lock.approve_targets({"t": _profile()}, key=KEY)

    def test_approved_wheel_beats_higher_priority_candidate(self) -> None:
        approved = self._approved_lock()
        current = _lock(
            [
                _wheel_package(
                    "foo",
                    [
                        "foo-1.0-cp312-cp312-manylinux_2_17_x86_64.whl",
                        "foo-1.0-py3-none-any.whl",
                    ],
                    SHA_A,
                ),
                _wheel_package("bar", ["bar-1.0-py3-none-any.whl"], SHA_B),
            ]
        )
        # A normal selection prefers the more specific wheel...
        normal = cast(
            "list[tuple[Package, PackageWheel]]",
            list(
                current.select(
                    environment=_py312_linux.environment, tags=_py312_linux.tags
                )
            ),
        )
        [(_, dist)] = [(p, d) for p, d in normal if p.name == "foo"]
        assert dist.filename == "foo-1.0-cp312-cp312-manylinux_2_17_x86_64.whl"
        # ... but the approved selection keeps the approved wheel.
        selected = cast(
            "list[tuple[Package, PackageWheel]]",
            list(current.select(approved_plan=approved, approval_target="t")),
        )
        assert [(p.name, d.filename) for p, d in selected] == [
            ("foo", "foo-1.0-py3-none-any.whl"),
            ("bar", "bar-1.0-py3-none-any.whl"),
        ]

    def test_missing_package_rejected(self) -> None:
        approved = self._approved_lock()
        current = _lock([_wheel_package("foo", ["foo-1.0-py3-none-any.whl"], SHA_A)])
        with pytest.raises(PylockSelectError, match="missing"):
            list(current.select(approved_plan=approved, approval_target="t"))

    def test_unexpected_package_rejected(self) -> None:
        approved = self._approved_lock()
        current = _lock(
            [
                _wheel_package("foo", ["foo-1.0-py3-none-any.whl"], SHA_A),
                _wheel_package("bar", ["bar-1.0-py3-none-any.whl"], SHA_B),
                _wheel_package("baz", ["baz-1.0-py3-none-any.whl"], SHA_C),
            ]
        )
        with pytest.raises(PylockSelectError, match="unexpected"):
            list(current.select(approved_plan=approved, approval_target="t"))

    def test_no_sdist_fallback(self) -> None:
        approved = self._approved_lock()
        current = _lock(
            [
                _wheel_package("foo", ["foo-1.0-py3-none-any.whl"], SHA_A),
                Package(
                    name=NormalizedName("bar"),
                    version=Version("1.0"),
                    sdist=_sdist("bar-1.0.tar.gz", SHA_B),
                ),
            ]
        )
        # A normal selection falls back to the sdist...
        normal = list(
            current.select(environment=_py312_linux.environment, tags=_py312_linux.tags)
        )
        bar_dist = next(d for p, d in normal if p.name == "bar")
        assert isinstance(bar_dist, PackageSdist)
        # ... but the approved selection does not.
        with pytest.raises(PylockSelectError, match="No wheel matching"):
            list(current.select(approved_plan=approved, approval_target="t"))

    def test_changed_digest_rejected(self) -> None:
        approved = self._approved_lock()
        current = _lock(
            [
                _wheel_package("foo", ["foo-1.0-py3-none-any.whl"], SHA_A),
                _wheel_package("bar", ["bar-1.0-py3-none-any.whl"], SHA_C),
            ]
        )
        with pytest.raises(PylockSelectError, match="No wheel matching"):
            list(current.select(approved_plan=approved, approval_target="t"))

    def test_no_partial_results(self) -> None:
        approved = self._approved_lock()
        current = _lock(
            [
                _wheel_package("foo", ["foo-1.0-py3-none-any.whl"], SHA_A),
                _wheel_package("bar", ["bar-1.0-py3-none-any.whl"], SHA_C),
            ]
        )
        iterator = current.select(approved_plan=approved, approval_target="t")
        # The first package would resolve, but nothing is yielded at all.
        with pytest.raises(PylockSelectError):
            next(iterator)

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"environment": _py312_linux.environment},
            {"tags": _py312_linux.tags},
            {"extras": []},
            {"dependency_groups": []},
            {"prefer_sdist_predicate": lambda _: False},
        ],
        ids=["environment", "tags", "extras", "dependency_groups", "predicate"],
    )
    def test_old_parameters_cannot_be_combined(self, kwargs: dict[str, Any]) -> None:
        approved = self._approved_lock()
        current = _lock([_wheel_package("foo", ["foo-1.0-py3-none-any.whl"], SHA_A)])
        with pytest.raises(PylockSelectError, match="cannot be combined"):
            list(current.select(approved_plan=approved, approval_target="t", **kwargs))

    def test_plan_and_target_must_be_given_together(self) -> None:
        approved = self._approved_lock()
        current = _lock([_wheel_package("foo", ["foo-1.0-py3-none-any.whl"], SHA_A)])
        with pytest.raises(PylockSelectError, match="together"):
            list(current.select(approved_plan=approved))
        with pytest.raises(PylockSelectError, match="together"):
            list(current.select(approval_target="t"))

    @pytest.mark.parametrize("plan", ["not-a-lock", 1])
    def test_invalid_plan(self, plan: Any) -> None:  # noqa: ANN401
        current = _lock([_wheel_package("foo", ["foo-1.0-py3-none-any.whl"], SHA_A)])
        with pytest.raises(PylockSelectError, match="Pylock instance"):
            list(current.select(approved_plan=plan, approval_target="t"))

    @pytest.mark.parametrize("target", ["", 1, None])
    def test_invalid_target(self, target: Any) -> None:  # noqa: ANN401
        approved = self._approved_lock()
        current = _lock([_wheel_package("foo", ["foo-1.0-py3-none-any.whl"], SHA_A)])
        with pytest.raises(PylockSelectError):
            list(current.select(approved_plan=approved, approval_target=target))

    def test_unapproved_plan(self) -> None:
        current = _lock([_wheel_package("foo", ["foo-1.0-py3-none-any.whl"], SHA_A)])
        with pytest.raises(PylockSelectError, match="no approval for target"):
            list(current.select(approved_plan=current, approval_target="t"))

    def test_unknown_target(self) -> None:
        approved = self._approved_lock()
        current = _lock([_wheel_package("foo", ["foo-1.0-py3-none-any.whl"], SHA_A)])
        with pytest.raises(PylockSelectError, match="no approval for target"):
            list(current.select(approved_plan=approved, approval_target="unknown"))

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("approval_id", ""),
            ("environment", {"os_name": "posix"}),
            ("tags", ()),
            ("packages", {"foo": ("foo-1.0-py3-none-any.whl", "A" * 64)}),
            ("proof", ""),
        ],
        ids=["id", "environment", "tags", "packages", "proof"],
    )
    def test_invalid_approval_data(self, field: str, value: Any) -> None:  # noqa: ANN401
        approved = self._approved_lock()
        assert approved.approvals is not None
        record = approved.approvals["t"]
        tampered_record = dataclasses.replace(record, **{field: value})
        tampered = dataclasses.replace(approved, approvals={"t": tampered_record})
        current = _lock(
            [
                _wheel_package("foo", ["foo-1.0-py3-none-any.whl"], SHA_A),
                _wheel_package("bar", ["bar-1.0-py3-none-any.whl"], SHA_B),
            ]
        )
        with pytest.raises(PylockSelectError, match="Invalid approval data"):
            list(current.select(approved_plan=tampered, approval_target="t"))

    def test_approval_data_of_wrong_type(self) -> None:
        approved = self._approved_lock()
        tampered = dataclasses.replace(approved, approvals={"t": "garbage"})  # type: ignore[dict-item]
        current = _lock([_wheel_package("foo", ["foo-1.0-py3-none-any.whl"], SHA_A)])
        with pytest.raises(PylockSelectError, match="Invalid approval data"):
            list(current.select(approved_plan=tampered, approval_target="t"))

    def test_normal_select_unaffected_by_approvals(self) -> None:
        approved = self._approved_lock()
        selected = list(
            approved.select(
                environment=_py312_linux.environment, tags=_py312_linux.tags
            )
        )
        assert [package.name for package, _ in selected] == ["foo", "bar"]
