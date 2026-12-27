"""Resolve Python package metadata from PyPI without running package code.

This deliberately conservative resolver reports uncertainty on conflicts. It never
downloads distributions or invokes pip. Results describe the running Python platform.
"""

import json
from collections import deque
from urllib.parse import quote
from urllib.request import Request, urlopen

from packaging.markers import default_environment
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.tags import sys_tags
from packaging.utils import InvalidWheelFilename, parse_wheel_filename
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version


class ResolutionUnavailable(ValueError):
    pass


class StaticDependencyResolver:
    MAX_PACKAGES = 150
    MAX_RESPONSE = 8 * 1024 * 1024

    def __init__(self, python_version=None):
        self._metadata = {}
        self._environment = default_environment()
        if python_version:
            try:
                target = Version(python_version)
            except InvalidVersion as error:
                raise ResolutionUnavailable("Invalid Python target.") from error
            if len(target.release) < 2 or ".".join(map(str, target.release[:2])) != self._environment["python_version"]:
                raise ResolutionUnavailable("A different Python minor version requires manual resolution.")
            self._environment["python_full_version"] = str(target)
        self._tags = set(sys_tags())

    def _get(self, name, version=""):
        key = (canonicalize_name(name), version)
        if key not in self._metadata:
            url = f"https://pypi.org/pypi/{quote(key[0], safe='')}"
            if version:
                url += f"/{quote(version, safe='')}"
            try:
                with urlopen(Request(url + "/json", headers={"User-Agent": "CyberNest"}), timeout=8) as response:
                    raw = response.read(self.MAX_RESPONSE + 1)
                if len(raw) > self.MAX_RESPONSE:
                    raise ValueError("metadata response too large")
                data = json.loads(raw)
                if not isinstance(data, dict):
                    raise ValueError("invalid metadata")
                self._metadata[key] = data
            except (OSError, ValueError) as error:
                raise ResolutionUnavailable(f"PyPI metadata unavailable for {key[0]}.") from error
        return self._metadata[key]

    def resolve(self, requirements, constraints=()):
        limits = {}
        for text in constraints:
            req = self._requirement(text)
            if req.marker and not req.marker.evaluate({**self._environment, "extra": ""}):
                continue
            limits.setdefault(canonicalize_name(req.name), []).append(req)
        queue = deque((self._requirement(text), "") for text in requirements)
        chosen, extras, expanded = {}, {}, set()
        while queue:
            req, parent_extra = queue.popleft()
            if req.marker and not req.marker.evaluate({**self._environment, "extra": parent_extra}):
                continue
            name = canonicalize_name(req.name)
            if name not in chosen:
                if len(chosen) >= self.MAX_PACKAGES:
                    raise ResolutionUnavailable("Dependency limit exceeded.")
                specs = [req, *limits.get(name, ())]
                releases = self._get(name).get("releases", {})
                candidates = []
                if not isinstance(releases, dict):
                    raise ResolutionUnavailable(f"Invalid release metadata for {name}.")
                for raw, files in releases.items():
                    try:
                        version = Version(raw)
                    except InvalidVersion:
                        continue
                    if version.is_prerelease or version.is_devrelease or not all(
                        spec.specifier.contains(version) for spec in specs
                    ):
                        continue
                    if isinstance(files, list) and any(
                        isinstance(file, dict) and file.get("packagetype") == "bdist_wheel"
                        and not file.get("yanked") and self._python_ok(file.get("requires_python"))
                        and self._wheel_ok(file.get("filename"))
                        for file in files
                    ):
                        candidates.append(version)
                if not candidates:
                    raise ResolutionUnavailable(f"No suitable wheel metadata for {name}.")
                chosen[name] = max(candidates)
            if not req.specifier.contains(chosen[name]):
                raise ResolutionUnavailable(f"Conflicting requirements for {name}; manual resolution required.")
            extras.setdefault(name, set()).update(req.extras)
            for extra in {"", *extras[name]}:
                key = (name, extra)
                if key in expanded:
                    continue
                expanded.add(key)
                info = self._get(name, str(chosen[name])).get("info")
                if not isinstance(info, dict) or not self._python_ok(info.get("requires_python")):
                    raise ResolutionUnavailable(f"Invalid or incompatible metadata for {name}.")
                dependencies = info.get("requires_dist") or []
                if not isinstance(dependencies, list):
                    raise ResolutionUnavailable(f"Invalid dependency metadata for {name}.")
                for value in dependencies:
                    queue.append((self._requirement(value), extra))
        return [f"{name}=={version}" for name, version in sorted(chosen.items())]

    @staticmethod
    def _requirement(value):
        try:
            req = Requirement(value)
        except (InvalidRequirement, TypeError) as error:
            raise ResolutionUnavailable("Invalid dependency metadata.") from error
        if req.url:
            raise ResolutionUnavailable("Direct URL, local and VCS dependencies require manual review.")
        return req

    def _python_ok(self, spec):
        try:
            return not spec or SpecifierSet(spec).contains(self._environment["python_full_version"])
        except (InvalidSpecifier, TypeError):
            return False

    def _wheel_ok(self, filename):
        try:
            return bool(parse_wheel_filename(filename)[3] & self._tags)
        except (InvalidWheelFilename, TypeError):
            return False
