import unittest

from scripts.ci.validate_root_arm import validate_root_arm


class RootArmTests(unittest.TestCase):
    def setUp(self):
        name = "[format('rg-azd-santa-{0}', parameters('environmentName'))]"
        self.group = {
            "type": "Microsoft.Resources/resourceGroups",
            "name": name,
            "tags": {
                "azd-env-name": "[parameters('environmentName')]",
                "azd-solution": "azd-santa",
            },
        }
        self.template = {
            "resources": [self.group],
            "outputs": {"AZURE_RESOURCE_GROUP": {"type": "string", "value": name}},
        }

    def test_accepts_single_tagged_group_with_matching_output(self):
        validate_root_arm(self.template)

    def test_rejects_other_resource_boundaries(self):
        deployment = {"type": "Microsoft.Resources/deployments"}
        storage = {"type": "Microsoft.Storage/storageAccounts"}
        second_group = {**self.group, "name": "rg-other"}
        for resources in (
            [],
            [deployment],
            [storage],
            [self.group, deployment],
            [self.group, storage],
            [self.group, second_group],
            [{**self.group, "resources": [storage]}],
            [{**self.group, "copy": {"name": "groups", "count": 2}}],
            [{**self.group, "condition": False}],
        ):
            with self.subTest(resources=resources):
                with self.assertRaises(ValueError):
                    validate_root_arm({**self.template, "resources": resources})

    def test_rejects_wrong_tags(self):
        self.group["tags"]["azd-env-name"] = "fixed-environment"
        with self.assertRaisesRegex(ValueError, "tags"):
            validate_root_arm(self.template)

    def test_rejects_wrong_output(self):
        self.template["outputs"]["AZURE_RESOURCE_GROUP"]["value"] = "rg-other"
        with self.assertRaisesRegex(ValueError, "AZURE_RESOURCE_GROUP"):
            validate_root_arm(self.template)
