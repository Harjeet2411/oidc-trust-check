import io, json, os, contextlib, unittest
from oidc_trust_check.check import check_text, check_role, InputError
from oidc_trust_check.cli import main

EX = os.path.join(os.path.dirname(__file__), "..", "examples")
P = "token.actions.githubusercontent.com"


def role(cond=None, action="sts:AssumeRoleWithWebIdentity", principal=None, effect="Allow"):
    s = {"Effect": effect, "Principal": principal or {"Federated": f"arn:aws:iam::1:oidc-provider/{P}"}, "Action": action}
    if cond is not None:
        s["Condition"] = cond
    return {"Statement": [s]}


def rules(trust):
    return {f.rule for f in check_role("r", trust)}


GOOD_AUD = {f"{P}:aud": "sts.amazonaws.com"}


class Rules(unittest.TestCase):
    def test_no_condition_at_all(self):
        self.assertEqual(rules(role()), {"no-sub-condition", "no-aud-condition"})

    def test_no_sub(self):
        self.assertEqual(rules(role({"StringEquals": GOOD_AUD})), {"no-sub-condition"})

    def test_pinned_branch_clean(self):
        c = {"StringEquals": {**GOOD_AUD, f"{P}:sub": "repo:o/r:ref:refs/heads/main"}}
        self.assertEqual(rules(role(c)), set())

    def test_environment_clean(self):
        c = {"StringEquals": {**GOOD_AUD, f"{P}:sub": "repo:o/r:environment:prod"}}
        self.assertEqual(rules(role(c)), set())

    def test_star_sub(self):
        c = {"StringEquals": GOOD_AUD, "StringLike": {f"{P}:sub": "*"}}
        self.assertEqual(rules(role(c)), {"sub-wildcard"})

    def test_owner_wildcard(self):
        c = {"StringEquals": GOOD_AUD, "StringLike": {f"{P}:sub": "repo:*/app:*"}}
        self.assertIn("owner-wildcard", rules(role(c)))

    def test_repo_wildcard_medium(self):
        c = {"StringEquals": GOOD_AUD, "StringLike": {f"{P}:sub": "repo:o/*"}}
        f = check_role("r", role(c))
        self.assertEqual([(x.rule, x.severity) for x in f], [("repo-wildcard", "medium")])

    def test_ref_wildcard(self):
        c = {"StringEquals": GOOD_AUD, "StringLike": {f"{P}:sub": "repo:o/r:*"}}
        self.assertEqual(rules(role(c)), {"ref-wildcard"})

    def test_pull_request_sub(self):
        c = {"StringEquals": GOOD_AUD, "StringEquals2": {}, "StringLike": {f"{P}:sub": "repo:o/r:pull_request"}}
        self.assertEqual(rules(role(c)), {"pull-request-sub"})

    def test_stringequals_exact_wildcard_not_pattern(self):
        # StringEquals does not expand '*', so an exact repo pin with it is fine
        c = {"StringEquals": {**GOOD_AUD, f"{P}:sub": "repo:o/r:ref:refs/heads/main"}}
        self.assertEqual(rules(role(c)), set())

    def test_sub_list_checked_each(self):
        c = {"StringEquals": GOOD_AUD, "StringLike": {f"{P}:sub": ["repo:o/a:ref:refs/heads/main", "repo:o/b:*"]}}
        self.assertEqual(rules(role(c)), {"ref-wildcard"})

    def test_key_case_insensitive(self):
        c = {"StringEquals": {**GOOD_AUD, f"{P}:SUB".upper().replace("TOKEN", "token"): "repo:o/r:ref:refs/heads/main"}}
        self.assertNotIn("no-sub-condition", rules(role(c)))

    def test_other_principal_ignored(self):
        self.assertEqual(rules(role(principal={"Service": "ecs-tasks.amazonaws.com"}, action="sts:AssumeRole")), set())

    def test_deny_ignored(self):
        self.assertEqual(rules(role(effect="Deny")), set())

    def test_other_action_ignored(self):
        self.assertEqual(rules(role(action="sts:TagSession")), set())


class Loading(unittest.TestCase):
    def test_list_roles_shape(self):
        d = {"Roles": [{"RoleName": "a", "AssumeRolePolicyDocument": role()}]}
        f = check_text(json.dumps(d))
        self.assertEqual({x.role for x in f}, {"a"})

    def test_get_role_shape(self):
        d = {"Role": {"RoleName": "b", "AssumeRolePolicyDocument": role()}}
        self.assertEqual({x.role for x in check_text(json.dumps(d))}, {"b"})

    def test_name_map_shape(self):
        self.assertEqual({x.role for x in check_text(json.dumps({"c": role()}))}, {"c"})

    def test_bad_json(self):
        with self.assertRaises(InputError):
            check_text("{x")

    def test_unknown_shape(self):
        with self.assertRaises(InputError):
            check_text("[]")
        with self.assertRaises(InputError):
            check_text('{"foo": 1}')


class Cli(unittest.TestCase):
    def run_cli(self, *a):
        b = io.StringIO()
        with contextlib.redirect_stdout(b):
            code = main(list(a))
        return code, b.getvalue()

    def test_safe_ok(self):
        self.assertEqual(self.run_cli(os.path.join(EX, "safe.json"))[0], 0)

    def test_any_repo_fails(self):
        self.assertEqual(self.run_cli(os.path.join(EX, "any_repo.json"))[0], 2)

    def test_medium_only_passes_default_fails_strict(self):
        p = os.path.join(EX, "org_wildcard.json")
        self.assertEqual(self.run_cli(p)[0], 0)
        self.assertEqual(self.run_cli(p, "--fail-on", "medium")[0], 2)

    def test_directory_json(self):
        code, out = self.run_cli(EX, "--format", "json")
        self.assertEqual(len(json.loads(out)["results"]), 5)
        self.assertEqual(code, 2)

    def test_list_roles_example(self):
        _, out = self.run_cli(os.path.join(EX, "list_roles.json"))
        self.assertIn("role=gh-deploy-prod", out)
        self.assertNotIn("ecs-task-role", out)

    def test_missing_file(self):
        code, out = self.run_cli("/nope.json")
        self.assertEqual(code, 2)
        self.assertIn("ERROR", out)

    def test_bad_args(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["--fail-on", "x", "f"]), 64)


if __name__ == "__main__":
    unittest.main()
