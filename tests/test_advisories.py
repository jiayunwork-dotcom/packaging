# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

from __future__ import annotations

import pathlib

import pytest

from packaging.advisories import AdvisoryPolicy
from packaging.metadata import Metadata
from packaging.ranges import VersionRange
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.version import Version


def pre(spec: str) -> VersionRange:
    """The range a spec describes inside a policy (pre-releases count)."""
    return SpecifierSet(spec, prereleases=True).to_range()


def metadata(text: str) -> Metadata:
    return Metadata.from_email(text, validate=False)


class TestSetAffected:
    def test_returns_none(self) -> None:
        policy = AdvisoryPolicy()
        assert policy.set_affected("pkg", "ADV-1", ">=1.0") is None

    def test_records_affected_range(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0,<2.0")
        assert Requirement("pkg>=1.5").exposure(policy, environment={}, at=0) == {
            "ADV-1": pre(">=1.5,<2.0")
        }

    def test_name_compared_normalized(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("Foo.Bar", "ADV-1", ">=1.0,<2.0")
        assert Requirement("foo-bar>=1.5").exposure(policy, environment={}, at=0) == {
            "ADV-1": pre(">=1.5,<2.0")
        }

    def test_replaces_previous_range(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0")
        policy.set_affected("pkg", "ADV-1", ">=2.0")
        assert Requirement("pkg").exposure(policy, environment={}, at=0) == {
            "ADV-1": pre(">=2.0")
        }

    def test_empty_spec_matches_everything(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", "")
        assert Requirement("pkg<3").exposure(policy, environment={}, at=0) == {
            "ADV-1": pre("<3")
        }

    def test_prereleases_count(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0a1")
        exposed = Requirement("pkg>=1.0b1").exposure(policy, environment={}, at=0)
        assert Version("1.0b2") in exposed["ADV-1"]
        assert Version("1.5a1") in exposed["ADV-1"]

    def test_withdraw(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0")
        assert policy.set_affected("pkg", "ADV-1", None) is None
        assert Requirement("pkg").exposure(policy, environment={}, at=0) == {}

    def test_withdraw_unknown_advisory_is_a_noop(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", None)
        assert Requirement("pkg").exposure(policy, environment={}, at=0) == {}

    @pytest.mark.parametrize(
        "name", ["", "foo bar", "-leading", "trailing-", ".dot", 123, None, True]
    )
    def test_invalid_name(self, name: object) -> None:
        policy = AdvisoryPolicy()
        with pytest.raises(ValueError):
            policy.set_affected(name, "ADV-1", ">=1.0")  # type: ignore[arg-type]

    @pytest.mark.parametrize("advisory", ["", 123, None, b"ADV-1"])
    def test_invalid_advisory(self, advisory: object) -> None:
        policy = AdvisoryPolicy()
        with pytest.raises(ValueError):
            policy.set_affected("pkg", advisory, ">=1.0")  # type: ignore[arg-type]

    @pytest.mark.parametrize("spec", [">=>1", "===1.0", "===", 123, 1.5])
    def test_invalid_spec(self, spec: object) -> None:
        policy = AdvisoryPolicy()
        with pytest.raises(ValueError):
            policy.set_affected("pkg", "ADV-1", spec)  # type: ignore[arg-type]

    def test_failed_update_leaves_policy_unchanged(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0,<2.0")
        with pytest.raises(ValueError):
            policy.set_affected("pkg", "ADV-1", "===1.5")
        assert Requirement("pkg").exposure(policy, environment={}, at=0) == {
            "ADV-1": pre(">=1.0,<2.0")
        }


class TestWaive:
    def test_returns_none(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0")
        assert policy.waive("pkg", "ADV-1", "<1.5", until=100) is None

    def test_waived_versions_are_not_exposed(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0,<2.0")
        policy.waive("pkg", "ADV-1", "<1.5", until=100)
        assert Requirement("pkg").exposure(policy, environment={}, at=50) == {
            "ADV-1": pre(">=1.5.dev0,<2.0")
        }

    @pytest.mark.parametrize(
        ("at", "expected"),
        [
            (99, pre(">=1.5.dev0,<2.0")),
            (100, pre(">=1.0,<2.0")),
            (101, pre(">=1.0,<2.0")),
        ],
    )
    def test_waiver_applies_only_before_until(
        self, at: int, expected: VersionRange
    ) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0,<2.0")
        policy.waive("pkg", "ADV-1", "<1.5", until=100)
        assert Requirement("pkg").exposure(policy, environment={}, at=at) == {
            "ADV-1": expected
        }

    def test_zero_until_never_applies(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0")
        policy.waive("pkg", "ADV-1", "", until=0)
        assert Requirement("pkg").exposure(policy, environment={}, at=0) == {
            "ADV-1": pre(">=1.0")
        }

    def test_waiver_clipped_to_affected_range(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0,<2.0")
        policy.waive("pkg", "ADV-1", "<3.0", until=100)
        assert Requirement("pkg").exposure(policy, environment={}, at=0) == {}

    def test_replace_waiver(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0,<2.0")
        policy.waive("pkg", "ADV-1", "<1.2", until=100)
        policy.waive("pkg", "ADV-1", "<1.4", until=100)
        assert Requirement("pkg").exposure(policy, environment={}, at=0) == {
            "ADV-1": pre(">=1.4.dev0,<2.0")
        }

    def test_revision_cannot_widen_waiver(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0,<1.5")
        policy.waive("pkg", "ADV-1", "", until=100)
        policy.set_affected("pkg", "ADV-1", ">=1.0,<2.0")
        assert Requirement("pkg").exposure(policy, environment={}, at=0) == {
            "ADV-1": pre(">=1.5.dev0,<2.0")
        }

    def test_version_moved_out_and_back_is_not_restored(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0,<2.0")
        policy.waive("pkg", "ADV-1", "<1.5", until=100)
        policy.set_affected("pkg", "ADV-1", ">=1.2,<2.0")
        policy.set_affected("pkg", "ADV-1", ">=1.0,<2.0")
        assert Requirement("pkg").exposure(policy, environment={}, at=0) == {
            "ADV-1": VersionRange.from_bounds(
                "1.0", "1.2", include_upper=False, prereleases=True
            )
            | pre(">=1.5.dev0,<2.0")
        }

    def test_point_version_moved_out_and_back_is_not_restored(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0,<2.0")
        policy.waive("pkg", "ADV-1", "==1.5", until=100)
        policy.set_affected("pkg", "ADV-1", ">=1.0,<2.0,!=1.5")
        policy.set_affected("pkg", "ADV-1", ">=1.0,<2.0")
        assert Requirement("pkg").exposure(policy, environment={}, at=0) == {
            "ADV-1": pre(">=1.0,<2.0")
        }

    def test_reissued_advisory_keeps_no_waiver(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0,<2.0")
        policy.waive("pkg", "ADV-1", "", until=100)
        policy.set_affected("pkg", "ADV-1", None)
        policy.set_affected("pkg", "ADV-1", ">=1.0,<2.0")
        assert Requirement("pkg").exposure(policy, environment={}, at=0) == {
            "ADV-1": pre(">=1.0,<2.0")
        }

    def test_advisories_are_independent_per_package(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("aaa", "ADV-1", ">=1.0")
        policy.set_affected("bbb", "ADV-1", ">=2.0")
        assert Requirement("aaa").exposure(policy, environment={}, at=0) == {
            "ADV-1": pre(">=1.0")
        }
        assert Requirement("bbb").exposure(policy, environment={}, at=0) == {
            "ADV-1": pre(">=2.0")
        }

    def test_other_advisories_are_checked_as_usual(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0,<2.0")
        policy.set_affected("pkg", "ADV-2", ">=1.5")
        policy.waive("pkg", "ADV-1", "", until=100)
        assert Requirement("pkg>=1.2").exposure(policy, environment={}, at=0) == {
            "ADV-2": pre(">=1.5")
        }

    def test_unknown_advisory_raises(self) -> None:
        policy = AdvisoryPolicy()
        with pytest.raises(ValueError, match="no advisory"):
            policy.waive("pkg", "ADV-1", "", until=100)

    def test_withdrawn_advisory_raises(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0")
        policy.set_affected("pkg", "ADV-1", None)
        with pytest.raises(ValueError, match="no advisory"):
            policy.waive("pkg", "ADV-1", "", until=100)

    @pytest.mark.parametrize("until", [True, False, -1, 1.5, "100", None])
    def test_invalid_until(self, until: object) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0")
        with pytest.raises(ValueError):
            policy.waive("pkg", "ADV-1", "", until=until)  # type: ignore[arg-type]

    @pytest.mark.parametrize("spec", ["===1.0", ">>>1", None, 1.5])
    def test_invalid_spec(self, spec: object) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0")
        with pytest.raises(ValueError):
            policy.waive("pkg", "ADV-1", spec, until=100)  # type: ignore[arg-type]

    def test_failed_waive_leaves_policy_unchanged(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0,<2.0")
        policy.waive("pkg", "ADV-1", "<1.4", until=100)
        with pytest.raises(ValueError):
            policy.waive("pkg", "ADV-1", "===1.0", until=100)
        assert Requirement("pkg").exposure(policy, environment={}, at=0) == {
            "ADV-1": pre(">=1.4.dev0,<2.0")
        }


class TestRequirementExposure:
    def test_marker_false_returns_empty(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0")
        requirement = Requirement("pkg>=1.0; python_version < '3'")
        assert requirement.exposure(policy, environment={}, at=0) == {}

    def test_environment_overrides_default(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0")
        requirement = Requirement("pkg>=1.0; sys_platform == 'win32'")
        assert requirement.exposure(
            policy, environment={"sys_platform": "win32"}, at=0
        ) == {"ADV-1": pre(">=1.0")}
        assert (
            requirement.exposure(policy, environment={"sys_platform": "linux"}, at=0)
            == {}
        )

    def test_extra_is_the_empty_string(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0")
        requirement = Requirement("pkg; extra == 'test'")
        assert requirement.exposure(policy, environment={"extra": "test"}, at=0) == {}

    def test_url_requirement_raises(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0")
        with pytest.raises(ValueError, match="URL"):
            Requirement("pkg @ https://example.com/pkg.tar.gz").exposure(
                policy, environment={}, at=0
            )

    def test_url_requirement_not_in_effect(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0")
        requirement = Requirement(
            "pkg @ https://example.com/pkg.tar.gz ; python_version < '3'"
        )
        assert requirement.exposure(policy, environment={}, at=0) == {}

    def test_arbitrary_equality_requirement_raises(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0")
        with pytest.raises(ValueError, match="==="):
            Requirement("pkg === 1.0").exposure(policy, environment={}, at=0)

    def test_arbitrary_equality_requirement_not_in_effect(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0")
        requirement = Requirement("pkg === 1.0 ; python_version < '3'")
        assert requirement.exposure(policy, environment={}, at=0) == {}

    @pytest.mark.parametrize("at", [True, False, -1, 1.5, "0", None])
    def test_invalid_at(self, at: object) -> None:
        policy = AdvisoryPolicy()
        with pytest.raises(ValueError):
            Requirement("pkg").exposure(policy, environment={}, at=at)  # type: ignore[arg-type]

    @pytest.mark.parametrize("policy", [None, object(), "policy"])
    def test_invalid_policy(self, policy: object) -> None:
        with pytest.raises(ValueError):
            Requirement("pkg").exposure(policy, environment={}, at=0)  # type: ignore[arg-type]

    @pytest.mark.parametrize("environment", ["nope", 42, [("sys_platform", "linux")]])
    def test_invalid_environment(self, environment: object) -> None:
        policy = AdvisoryPolicy()
        with pytest.raises(ValueError):
            Requirement("pkg").exposure(
                policy, environment=environment, at=0  # type: ignore[arg-type]
            )

    def test_non_string_environment_value(self) -> None:
        policy = AdvisoryPolicy()
        with pytest.raises(ValueError):
            Requirement("pkg; python_version < '4'").exposure(
                policy, environment={"python_version": 4}, at=0  # type: ignore[dict-item]
            )

    def test_environment_defaults_to_detected(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0")
        assert Requirement("pkg>=1.0").exposure(policy, environment=None, at=0) == {
            "ADV-1": pre(">=1.0")
        }

    def test_no_advisory_for_package(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("other", "ADV-1", ">=1.0")
        assert Requirement("pkg").exposure(policy, environment={}, at=0) == {}

    def test_empty_exposure_is_omitted(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=5.0")
        assert Requirement("pkg<4").exposure(policy, environment={}, at=0) == {}

    def test_multiple_advisories(self) -> None:
        policy = AdvisoryPolicy()
        policy.set_affected("pkg", "ADV-1", ">=1.0,<2.0")
        policy.set_affected("pkg", "ADV-2", "==1.5")
        assert Requirement("pkg>=1.0").exposure(policy, environment={}, at=0) == {
            "ADV-1": pre(">=1.0,<2.0"),
            "ADV-2": pre("==1.5"),
        }


class TestMetadataExposures:
    def test_reads_requires_dist(self) -> None:
        meta = metadata(
            "Metadata-Version: 2.1\n"
            "Name: demo\n"
            "Version: 1.0\n"
            "Requires-Dist: pkginfo\n"
            "Requires-Dist: zope.interface (>3.5.0)\n"
            "Requires-Dist: pywin32 >1.0; sys_platform == 'win32'\n"
            "Requires-Dist: reportlab; extra == 'pdf'\n"
        )
        policy = AdvisoryPolicy()
        policy.set_affected("pkginfo", "CVE-1", "<2.0")
        policy.set_affected("zope-interface", "CVE-2", ">=3.0,<4.0")
        policy.set_affected("pywin32", "CVE-3", "")
        policy.set_affected("reportlab", "CVE-4", "")

        # pywin32's marker does not hold, and extra is always "", so only
        # pkginfo and zope-interface are in effect.
        assert meta.exposures(policy, environment={"sys_platform": "linux"}, at=0) == {
            "pkginfo": {"CVE-1": pre("<2.0")},
            "zope-interface": {"CVE-2": pre(">3.5.0") & pre(">=3.0,<4.0")},
        }

        # Overriding a string field of the environment brings pywin32 in.
        exposed = meta.exposures(policy, environment={"sys_platform": "win32"}, at=0)
        assert exposed["pywin32"] == {"CVE-3": pre(">1.0")}

    def test_same_name_requirements_are_intersected(self) -> None:
        meta = metadata(
            "Metadata-Version: 2.1\n"
            "Name: demo\n"
            "Version: 1.0\n"
            "Requires-Dist: foo (>=1.0)\n"
            "Requires-Dist: foo (<2.0)\n"
        )
        policy = AdvisoryPolicy()
        policy.set_affected("foo", "CVE-1", ">=1.5")
        assert meta.exposures(policy, environment={}, at=0) == {
            "foo": {"CVE-1": pre(">=1.5,<2.0")}
        }

    def test_packages_without_impact_are_omitted(self) -> None:
        meta = metadata(
            "Metadata-Version: 2.1\n"
            "Name: demo\n"
            "Version: 1.0\n"
            "Requires-Dist: foo\n"
            "Requires-Dist: bar\n"
        )
        policy = AdvisoryPolicy()
        policy.set_affected("foo", "CVE-1", ">=1.0")
        assert meta.exposures(policy, environment={}, at=0) == {
            "foo": {"CVE-1": pre(">=1.0")}
        }

    def test_no_requires_dist(self) -> None:
        meta = metadata("Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n")
        policy = AdvisoryPolicy()
        assert meta.exposures(policy, environment={}, at=0) == {}

    def test_url_requirement_raises(self) -> None:
        meta = metadata(
            "Metadata-Version: 2.1\n"
            "Name: demo\n"
            "Version: 1.0\n"
            "Requires-Dist: bar @ https://example.com/bar.tar.gz\n"
        )
        with pytest.raises(ValueError, match="URL"):
            meta.exposures(AdvisoryPolicy(), environment={}, at=0)

    def test_url_requirement_not_in_effect(self) -> None:
        meta = metadata(
            "Metadata-Version: 2.1\n"
            "Name: demo\n"
            "Version: 1.0\n"
            "Requires-Dist: bar @ https://example.com/bar.tar.gz ; python_version < '3'\n"
        )
        assert meta.exposures(AdvisoryPolicy(), environment={}, at=0) == {}

    def test_arbitrary_equality_requirement_raises(self) -> None:
        meta = metadata(
            "Metadata-Version: 2.1\n"
            "Name: demo\n"
            "Version: 1.0\n"
            "Requires-Dist: baz === 1.0\n"
        )
        with pytest.raises(ValueError, match="==="):
            meta.exposures(AdvisoryPolicy(), environment={}, at=0)

    def test_invalid_at(self) -> None:
        meta = metadata("Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n")
        with pytest.raises(ValueError):
            meta.exposures(AdvisoryPolicy(), environment={}, at=-1)

    def test_invalid_policy(self) -> None:
        meta = metadata("Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n")
        with pytest.raises(ValueError):
            meta.exposures(object(), environment={}, at=0)  # type: ignore[arg-type]

    def test_everything_fixture(self) -> None:
        path = pathlib.Path(__file__).parent / "metadata" / "everything.metadata"
        meta = Metadata.from_email(path.read_text(encoding="utf-8"), validate=False)

        policy = AdvisoryPolicy()
        policy.set_affected("pkginfo", "CVE-P", "<1.0")
        policy.set_affected("pastedeploy", "CVE-D", ">=2.0,<3.0")
        policy.set_affected("zope-interface", "CVE-Z", "<4.0")
        policy.waive("zope-interface", "CVE-Z", "<3.6", until=500)

        # reportlab is guarded by an extra marker and pywin32 by sys_platform,
        # so neither is in effect here.
        assert meta.exposures(
            policy, environment={"sys_platform": "linux"}, at=100
        ) == {
            "pkginfo": {"CVE-P": pre("<1.0")},
            "pastedeploy": {"CVE-D": pre(">=2.0,<3.0")},
            "zope-interface": {"CVE-Z": (pre(">3.5.0") & pre("<4.0")) - pre("<3.6")},
        }
