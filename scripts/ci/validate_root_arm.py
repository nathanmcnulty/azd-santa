"""Validate the resource boundary of the compiled Santa root ARM template."""

import json
import sys


def validate_root_arm(template):
    resources = template.get("resources")
    if not isinstance(resources, list) or len(resources) != 1:
        raise ValueError("Expected exactly one resource in the root ARM resources array.")

    group = resources[0]
    if not isinstance(group, dict) or group.get("type") != "Microsoft.Resources/resourceGroups":
        raise ValueError("Expected the sole root ARM resource to be Microsoft.Resources/resourceGroups.")
    for property_name in ("resources", "copy", "condition"):
        if property_name in group:
            raise ValueError(f"Unexpected resource group property: {property_name}.")

    expected_name = "[format('rg-azd-santa-{0}', parameters('environmentName'))]"
    if group.get("name") != expected_name:
        raise ValueError("Expected the resource group name to be derived from environmentName.")
    expected_tags = {
        "azd-env-name": "[parameters('environmentName')]",
        "azd-solution": "azd-santa",
    }
    if group.get("tags") != expected_tags:
        raise ValueError("Expected the root resource group to have the Santa solution and environment tags.")

    output = template.get("outputs", {}).get("AZURE_RESOURCE_GROUP")
    if output != {"type": "string", "value": expected_name}:
        raise ValueError("Expected AZURE_RESOURCE_GROUP to return the root resource group name as a string.")


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as compiled_template:
        try:
            validate_root_arm(json.load(compiled_template))
        except ValueError as error:
            raise SystemExit(f"Invalid root ARM template: {error}") from None
    print("Root ARM template contains one Santa resource group with the expected tags and output.")
