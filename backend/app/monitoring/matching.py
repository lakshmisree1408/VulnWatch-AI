"""Conservative CPE identity/version matching. Never infer safety or organizational exploitability."""

import re


def parse_cpe(value: str):
    if not isinstance(value, str) or len(value) > 512:
        raise ValueError("Invalid CPE string")
    parts = []
    current = ""
    escaped = False
    for character in value:
        if escaped:
            current += character
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == ":":
            parts.append(current)
            current = ""
        else:
            current += character
    if escaped:
        raise ValueError("Incomplete CPE escape")
    parts.append(current)
    if (
        len(parts) != 13
        or parts[:2] != ["cpe", "2.3"]
        or parts[2] not in ("a", "o", "h")
    ):
        raise ValueError("Expected a complete CPE 2.3 formatted string")
    return parts


def numeric_version(value):
    if (
        not isinstance(value, str)
        or len(value) > 100
        or not re.fullmatch(r"\d+(?:\.\d+)*", value)
    ):
        return None
    return tuple(int(part) for part in value.split("."))


def compare_versions(left, right):
    a, b = numeric_version(left), numeric_version(right)
    if a is None or b is None:
        return None
    length = max(len(a), len(b))
    a += (0,) * (length - len(a))
    b += (0,) * (length - len(b))
    return (a > b) - (a < b)


def candidates(value, uncertain=False, negated=False):
    if isinstance(value, list):
        for item in value:
            yield from candidates(item, uncertain, negated)
    elif isinstance(value, dict):
        nodes = [
            item
            for key in ("nodes", "children")
            for item in (value.get(key) if isinstance(value.get(key), list) else [])
            if isinstance(item, dict)
        ]
        matches = [
            item
            for item in (
                value.get("cpeMatch") if isinstance(value.get("cpeMatch"), list) else []
            )
            if isinstance(item, dict)
        ]
        context = uncertain or (
            value.get("operator") == "AND" and len(nodes) + len(matches) > 1
        )
        negated = negated or value.get("negate", False)
        for item in matches:
            if isinstance(item, dict) and item.get("vulnerable") is True:
                yield item, context, negated
        for node in nodes:
            yield from candidates(node, context, negated)


def match_software(software, row):
    vendor, product, part = software.vendor, software.product, "a"
    version = software.installed_version
    if software.cpe23:
        try:
            parsed = parse_cpe(software.cpe23)
            part, vendor, product = parsed[2:5]
            if not version and parsed[5] not in ("*", "-"):
                version = parsed[5]
        except ValueError:
            return None
    if not vendor or not product:
        return None
    found = []
    for item, context, negated in candidates(row.affected_software or []):
        try:
            parsed = parse_cpe(item.get("criteria", ""))
        except ValueError:
            continue
        if (parsed[2], parsed[3].casefold(), parsed[4].casefold()) != (
            part,
            vendor.casefold(),
            product.casefold(),
        ):
            continue
        evidence = {
            "criteria": item["criteria"],
            "version_constraints": {
                key: value for key, value in item.items() if key.startswith("version")
            },
            "context_required": context,
            "negated": bool(negated),
        }
        if negated:
            found.append(
                (
                    "unknown",
                    "Negated applicability requires additional context; no positive applicability assertion.",
                    evidence,
                )
            )
            continue
        if not version or version in ("*", "-"):
            found.append(
                (
                    "unknown",
                    "Installed version is unknown for this structured product identity.",
                    evidence,
                )
            )
            continue
        exact = parsed[5]
        constraints = [
            (key, item[key])
            for key in (
                "versionStartIncluding",
                "versionStartExcluding",
                "versionEndIncluding",
                "versionEndExcluding",
            )
            if key in item
        ]
        if exact not in ("*", "-"):
            if exact != version:
                continue
        elif constraints:
            results = []
            for key, bound in constraints:
                comparison = compare_versions(version, bound)
                if comparison is None:
                    results.append(None)
                else:
                    results.append(
                        comparison >= 0
                        if key == "versionStartIncluding"
                        else comparison > 0
                        if key == "versionStartExcluding"
                        else comparison <= 0
                        if key == "versionEndIncluding"
                        else comparison < 0
                    )
            if False in results:
                continue
            if None in results:
                found.append(
                    (
                        "unknown",
                        "Version ordering is unsupported for these vendor version strings.",
                        evidence,
                    )
                )
                continue
        else:
            found.append(
                (
                    "possible",
                    "Product identity matches, but explicit affected-version constraints are unavailable.",
                    evidence,
                )
            )
            continue
        if context or any(value not in ("*", "-") for value in parsed[6:]):
            found.append(
                (
                    "possible",
                    "Identity/version match, but platform/AND applicability prerequisites are not verified.",
                    evidence,
                )
            )
        else:
            found.append(
                (
                    "confirmed",
                    "User-declared structured identity/version matches a documented vulnerable CPE constraint; exploitability is not established.",
                    evidence,
                )
            )
    if found:
        return min(
            found,
            key=lambda item: {"confirmed": 0, "possible": 1, "unknown": 2}[item[0]],
        )
    # CISA association is a possible product association only, with no version assertion.
    cisa = row.cisa_data if isinstance(row.cisa_data, dict) else {}
    if (
        str(cisa.get("vendorProject", "")).casefold() == vendor.casefold()
        and str(cisa.get("product", "")).casefold() == product.casefold()
    ):
        return (
            "possible",
            "Exact CISA vendor/product association; affected installed versions are not documented.",
            {"source": "CISA KEV vendorProject/product"},
        )
    return None
