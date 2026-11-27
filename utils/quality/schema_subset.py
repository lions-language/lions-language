#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Validate the JSON-Schema vocabulary used by Lions quality artifacts.

The quality runners intentionally have no third-party Python dependency.  This
module implements the small Draft 2020-12 subset used by the checked-in schemas
and rejects an unsupported keyword instead of silently pretending validation
happened.
"""

import re


SUPPORTED_KEYWORDS = {
    "$schema", "$id", "title", "description", "type", "const", "enum",
    "required", "properties", "additionalProperties", "items", "minItems",
    "maxItems", "minimum", "maximum", "minLength", "maxLength", "pattern",
    "$defs", "$ref", "allOf",
}


def _matches_type(value, expected):
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "null":
        return value is None
    raise ValueError("unsupported JSON Schema type at validation time: " + str(expected))


def _resolve_local_reference(root_schema, reference, path):
    if not isinstance(reference, str) or not reference.startswith("#/"):
        raise ValueError(path + ": only local JSON Schema references are supported")
    target = root_schema
    for raw_part in reference[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if not isinstance(target, dict) or part not in target:
            raise ValueError(path + ": unresolved local JSON Schema reference " + reference)
        target = target[part]
    if not isinstance(target, dict):
        raise ValueError(path + ": JSON Schema reference target is not an object")
    return target


def validate_instance(value, schema, path="$", root_schema=None):
    if not isinstance(schema, dict):
        raise ValueError(path + ": schema node is not an object")
    if root_schema is None:
        root_schema = schema
    unsupported = set(schema) - SUPPORTED_KEYWORDS
    if unsupported:
        raise ValueError(path + ": unsupported JSON Schema keywords: " +
                         ", ".join(sorted(unsupported)))
    if "$ref" in schema:
        validate_instance(
            value, _resolve_local_reference(root_schema, schema["$ref"], path),
            path, root_schema)
    for index, child_schema in enumerate(schema.get("allOf", [])):
        validate_instance(value, child_schema, path + ".allOf[{}]".format(index), root_schema)
    if "const" in schema and value != schema["const"]:
        raise ValueError(path + ": value does not match const")
    if "enum" in schema and value not in schema["enum"]:
        raise ValueError(path + ": value is outside enum")
    expected_type = schema.get("type")
    if expected_type is not None and not _matches_type(value, expected_type):
        raise ValueError(path + ": expected type " + expected_type)

    if isinstance(value, dict):
        required = schema.get("required", [])
        missing = [name for name in required if name not in value]
        if missing:
            raise ValueError(path + ": missing required properties: " +
                             ", ".join(sorted(missing)))
        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            extra = set(value) - set(properties)
            if extra:
                raise ValueError(path + ": additional properties are forbidden: " +
                                 ", ".join(sorted(extra)))
        for name, child_schema in properties.items():
            if name in value:
                validate_instance(value[name], child_schema, path + "." + name, root_schema)

    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            raise ValueError(path + ": array has too few items")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            raise ValueError(path + ": array has too many items")
        if "items" in schema:
            for index, item in enumerate(value):
                validate_instance(item, schema["items"], "{}[{}]".format(path, index), root_schema)

    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            raise ValueError(path + ": string is shorter than minLength")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            raise ValueError(path + ": string is longer than maxLength")
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            raise ValueError(path + ": string does not match pattern")

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            raise ValueError(path + ": number is below minimum")
        if "maximum" in schema and value > schema["maximum"]:
            raise ValueError(path + ": number is above maximum")
