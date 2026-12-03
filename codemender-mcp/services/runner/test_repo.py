"""Tests for anonymous-first GitClient cloning, git config isolation, and auth fallback."""

import base64
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from services.runner.repo import GitClient, GitHubClient, RepoError, RepoRef

_PROMPT_ERR = (
    b"Cloning into '/tmp/x'...\n"
    b"fatal: could not read Username for 'https://github.com': terminal prompts disabled\n"
)
_AUTH_FAILED_ERR = (
    b"remote: Invalid username or token.\n"
    b"fatal: Authentication failed for 'https://github.com/avnit/private-repo.git/'\n"
)
_NOT_FOUND_ERR = (
    b"remote: Repository not found.\n"
    b"fatal: repository 'https://github.com/avnit/private-repo.git/' not found\n"
)
_RATE_LIMIT_ERR = (
    b"fatal: unable to access 'https://github.com/avnit/public-repo.git/': "
    b"The requested URL returned error: 429\n"
)


def _res(returncode: int = 0, stdout: bytes = b"abc123\n", stderr: bytes = b""):
  return subprocess.CompletedProcess(
      args=[], returncode=returncode, stdout=stdout, stderr=stderr
  )


def _has_extra_header(cmd: list[str]) -> bool:
  return any("extraHeader=" in part for part in cmd)


class TestGitClientPublicRepoAuth(unittest.TestCase):

  def setUp(self):
    self.repo = RepoRef.parse("avnit/public-repo")
    self.tmp = Path(tempfile.mkdtemp())
    self.addCleanup(shutil.rmtree, self.tmp, True)

  def test_public_clone_is_anonymous_even_when_token_is_configured(self):
    client = GitClient(token="ghp_expired_or_stale_token\n")
    with mock.patch(
        "services.runner.repo.subprocess.run", side_effect=[_res(), _res(stdout=b"deadbeef\n")]
    ) as run:
      sha = client.clone(self.repo, self.tmp / "repo", ref="main")
    self.assertEqual(sha, "deadbeef")
    clone_cmd = run.call_args_list[0].args[0]
    self.assertFalse(_has_extra_header(clone_cmd))
    self.assertIn("credential.helper=", clone_cmd)
    self.assertIn("credential.interactive=never", clone_cmd)
    self.assertIn("core.askPass=", clone_cmd)
    self.assertIn("http.emptyAuth=false", clone_cmd)
    clone_kwargs = run.call_args_list[0].kwargs
    self.assertEqual(clone_kwargs["stdin"], subprocess.DEVNULL)
    env = clone_kwargs["env"]
    self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")
    self.assertEqual(env["GCM_INTERACTIVE"], "never")
    self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
    self.assertEqual(env["GIT_CONFIG_GLOBAL"], os.devnull)

  def test_ambient_git_config_and_askpass_env_vars_are_stripped(self):
    poisoned = {
        "GIT_ASKPASS": "/bin/false",
        "SSH_ASKPASS": "/bin/false",
        "SSH_ASKPASS_REQUIRE": "force",
        "GIT_CONFIG": "/tmp/evil.gitconfig",
        "GIT_CONFIG_PARAMETERS": "'credential.helper=store'",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "url.git@github.com:.insteadOf",
        "GIT_CONFIG_VALUE_0": "https://github.com/",
    }
    client = GitClient()
    with mock.patch.dict(os.environ, poisoned, clear=False):
      with mock.patch(
          "services.runner.repo.subprocess.run", return_value=_res()
      ) as run:
        client.clone(self.repo, self.tmp / "repo")
    env = run.call_args_list[0].kwargs["env"]
    for key in poisoned:
      self.assertNotIn(key, env)
    self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
    self.assertEqual(env["GIT_CONFIG_GLOBAL"], os.devnull)

  def test_private_repo_retries_with_stripped_token_after_anonymous_challenge(self):
    client = GitClient(token="  ghp_valid_token\n")
    dest = self.tmp / "repo"

    def _side_effect(cmd, **_kwargs):
      if "rev-parse" in cmd:
        return _res(stdout=b"11112222\n")
      if not _has_extra_header(cmd):
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "partial").write_text("leftover")
        return _res(128, stderr=_PROMPT_ERR)
      self.assertFalse(dest.exists(), "partial clone dir must be cleaned before auth retry")
      return _res()

    with mock.patch(
        "services.runner.repo.subprocess.run", side_effect=_side_effect
    ) as run:
      sha = client.clone(self.repo, dest, ref="main")
    self.assertEqual(sha, "11112222")
    self.assertEqual(len(run.call_args_list), 3)  # anon clone, auth clone, rev-parse
    anon_cmd = run.call_args_list[0].args[0]
    auth_cmd = run.call_args_list[1].args[0]
    self.assertFalse(_has_extra_header(anon_cmd))
    header = next(a for a in auth_cmd if a.startswith("http.https://github.com/.extraHeader="))
    encoded = header.rsplit(" ", 1)[1]
    self.assertEqual(base64.b64decode(encoded).decode(), "x-access-token:ghp_valid_token")

  def test_private_repo_404_and_429_retry_with_token(self):
    for stderr in (_NOT_FOUND_ERR, _RATE_LIMIT_ERR):
      with self.subTest(stderr=stderr[:40]):
        client = GitClient(token="ghp_tok")
        with mock.patch(
            "services.runner.repo.subprocess.run",
            side_effect=[_res(128, stderr=stderr), _res(), _res(stdout=b"abcd\n")],
        ) as run:
          self.assertEqual(client.clone(self.repo, self.tmp / "repo"), "abcd")
        self.assertFalse(_has_extra_header(run.call_args_list[0].args[0]))
        self.assertTrue(_has_extra_header(run.call_args_list[1].args[0]))

  def test_exact_sha_fetch_tries_anonymous_first_then_auth(self):
    sha = "a" * 40
    client = GitClient(token="ghp_tok")
    responses = [
        _res(),  # git init
        _res(),  # git remote add
        _res(128, stderr=_PROMPT_ERR),  # anon fetch --depth 2
        _res(),  # auth fetch --depth 2
        _res(),  # git checkout
        _res(stdout=f"{sha}\n".encode()),  # git rev-parse
    ]
    with mock.patch(
        "services.runner.repo.subprocess.run", side_effect=responses
    ) as run:
      self.assertEqual(client.clone(self.repo, self.tmp / "sha_repo", ref=sha), sha)
    self.assertFalse(_has_extra_header(run.call_args_list[2].args[0]))
    self.assertTrue(_has_extra_header(run.call_args_list[3].args[0]))

  def test_missing_token_does_not_retry_full_clone_on_auth_error(self):
    client = GitClient(token="   \n")
    with mock.patch(
        "services.runner.repo.subprocess.run", return_value=_res(128, stderr=_PROMPT_ERR)
    ) as run:
      with self.assertRaises(RepoError) as ctx:
        client.clone(self.repo, self.tmp / "repo", ref="main")
    self.assertEqual(run.call_count, 1)
    msg = str(ctx.exception)
    self.assertIn("clone anonymously without credentials", msg)
    self.assertIn("GITHUB_TOKEN", msg)

  def test_rejected_token_hint_and_full_redaction(self):
    token = "ghp_super_secret_value"
    b64 = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    leaked = _AUTH_FAILED_ERR + f"raw={token} b64={b64}\n".encode()
    client = GitClient(token=token)
    with mock.patch(
        "services.runner.repo.subprocess.run",
        side_effect=[_res(128, stderr=_PROMPT_ERR), _res(128, stderr=leaked)],
    ) as run:
      with self.assertRaises(RepoError) as ctx:
        client.clone(self.repo, self.tmp / "repo")
    # 1 anon attempt + 1 auth attempt; no redundant full-clone fallback.
    self.assertEqual(run.call_count, 2)
    msg = str(ctx.exception)
    self.assertIn("GitHub rejected the configured GITHUB_TOKEN", msg)
    self.assertNotIn(token, msg)
    self.assertNotIn(b64, msg)

  def test_token_without_repo_access_hint(self):
    client = GitClient(token="ghp_tok")
    with mock.patch(
        "services.runner.repo.subprocess.run",
        side_effect=[_res(128, stderr=_NOT_FOUND_ERR), _res(128, stderr=_NOT_FOUND_ERR)],
    ):
      with self.assertRaises(RepoError) as ctx:
        client.clone(self.repo, self.tmp / "repo")
    self.assertIn("could not see avnit/public-repo", str(ctx.exception))

  def test_unrelated_error_skips_auth_retry_and_has_no_hint(self):
    client = GitClient(token="ghp_tok")
    timeout_err = b"fatal: unable to access: Connection timed out\n"
    with mock.patch(
        "services.runner.repo.subprocess.run",
        side_effect=[_res(128, stderr=timeout_err), _res(128, stderr=timeout_err)],
    ) as run:
      with self.assertRaises(RepoError) as ctx:
        client.clone(self.repo, self.tmp / "repo")
    # Shallow anon failed -> full anon fallback; neither call attached auth headers.
    self.assertEqual(run.call_count, 2)
    self.assertFalse(_has_extra_header(run.call_args_list[0].args[0]))
    self.assertFalse(_has_extra_header(run.call_args_list[1].args[0]))
    self.assertNotIn("[", str(ctx.exception))

  def test_push_still_sends_auth_header(self):
    client = GitClient(token="ghp_push\n")
    with mock.patch(
        "services.runner.repo.subprocess.run",
        side_effect=[_res(), _res(), _res(), _res(), _res(stdout=b"f" * 40 + b"\n")],
    ) as run:
      client.apply_and_push(
          self.repo,
          self.tmp,
          base_sha="a" * 40,
          branch="codemender/fix-1",
          patch=b"diff",
          message="fix",
      )
    push_cmd = run.call_args_list[3].args[0]
    self.assertIn("push", push_cmd)
    self.assertTrue(_has_extra_header(push_cmd))

  def test_parse_github_host_case_insensitive(self):
    ref = RepoRef.parse("https://GitHub.com/Avnit/DemoRepo.git")
    self.assertTrue(ref.github)
    self.assertEqual(ref.full_name, "Avnit/DemoRepo")
    self.assertEqual(ref.clone_url, "https://github.com/Avnit/DemoRepo.git")

  def test_github_client_strips_token_and_allows_anonymous_default_branch(self):
    self.assertEqual(GitHubClient("  ghp_secret\n")._token, "ghp_secret")  # pylint: disable=protected-access
    resp = mock.MagicMock(status_code=200)
    resp.json.return_value = {"default_branch": "main"}
    with mock.patch("services.runner.repo.requests.request", return_value=resp) as req:
      self.assertEqual(GitHubClient("").default_branch("avnit/public-repo"), "main")
    self.assertNotIn("Authorization", req.call_args.kwargs["headers"])
    with self.assertRaises(RepoError):
      GitHubClient("").open_pull_request(
          "avnit/public-repo", head="b", base="main", title="t", body="body"
      )

  @unittest.skipIf(shutil.which("git") is None, "git not installed")
  def test_clone_ignores_poisoned_global_gitconfig_and_credential_helper(self):
    origin, seed, work = self.tmp / "origin.git", self.tmp / "seed", self.tmp / "work"
    subprocess.run(["git", "init", "--bare", "-b", "main", str(origin)], check=True, capture_output=True)
    subprocess.run(["git", "init", "-b", "main", str(seed)], check=True, capture_output=True)
    (seed / "README.md").write_text("hi\n")
    subprocess.run(["git", "add", "."], cwd=seed, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-m", "init"],
        cwd=seed, check=True, capture_output=True,
    )
    subprocess.run(["git", "push", str(origin), "main"], cwd=seed, check=True, capture_output=True)

    poisoned_cfg = self.tmp / "poisoned.gitconfig"
    poisoned_cfg.write_text(
        "[credential]\n"
        "\thelper = !sh -c 'echo POISONED_HELPER >&2; exit 99'\n"
        f"[url \"https://broken.invalid/\"]\n"
        f"\tinsteadOf = file://{origin}\n"
    )
    with mock.patch.dict(
        os.environ,
        {"GIT_CONFIG_GLOBAL": str(poisoned_cfg), "GIT_ASKPASS": "/bin/false"},
        clear=False,
    ):
      repo = RepoRef(clone_url=f"file://{origin}", full_name="local/origin", github=False)
      sha = GitClient(token="ghp_unused").clone(repo, work, ref="main")
    self.assertEqual(len(sha), 40)
    self.assertEqual((work / "README.md").read_text(), "hi\n")


if __name__ == "__main__":
  unittest.main()
