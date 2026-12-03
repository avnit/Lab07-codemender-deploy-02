"""Repository access: parse repo specs, clone, snapshot, apply patches, open PRs.

Public repositories are cloned anonymously first with git isolated from ambient
system/global configs, credential helpers, and askpass hooks so non-interactive
containers never prompt for credentials or fail because of a stale token.

Credentials stay on the MCP server. When an anonymous read of a github.com repo
fails with an auth/not-found/rate-limit error (or when pushing fix branches),
the GitHub token is passed to git per command via `http.extraHeader` and is
never written to `.git/config`, so the snapshot tarball sent to the sandbox job
contains no secrets (ADR-0002).
"""

from __future__ import annotations

import base64
import dataclasses
import logging
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
from typing import Any, Optional, Sequence
import urllib.parse

import requests

logger = logging.getLogger(__name__)

_GIT_TIMEOUT_SECONDS = 900
_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")
_OWNER_REPO_RE = re.compile(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?$")
_TAR_EXCLUDES = ("__pycache__", ".cm_project", ".exploit")

# Per-command git config flags that disable credential helpers, interactive
# prompts, askpass scripts, and preemptive empty-auth challenges.
_ISOLATED_GIT_CONFIG: tuple[str, ...] = (
    "-c", "credential.helper=",
    "-c", "credential.interactive=never",
    "-c", "core.askPass=",
    "-c", "http.emptyAuth=false",
)
# Ambient environment variables that can inject global git configs, credential
# rewrites, or interactive askpass helpers into container/workstation runs.
_STRIPPED_GIT_ENV_KEYS: frozenset[str] = frozenset({
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "SSH_ASKPASS_REQUIRE",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
})
_AUTH_FAILURE_RE = re.compile(
    r"could not read Username|could not read Password|Authentication failed"
    r"|terminal prompts disabled|HTTP 401|HTTP 403|returned error: 40[13]"
    r"|Anonymous access|Invalid username or (?:password|token)",
    re.IGNORECASE,
)
_NOT_FOUND_RE = re.compile(
    r"Repository not found|repository\s+['\"]?[^'\"\s]+['\"]?\s+not found"
    r"|returned error: 404|HTTP 404",
    re.IGNORECASE,
)
_RATE_LIMIT_RE = re.compile(
    r"returned error: 429|HTTP 429|rate limit",
    re.IGNORECASE,
)


def _is_auth_or_not_found(err: str) -> bool:
  return bool(_AUTH_FAILURE_RE.search(err) or _NOT_FOUND_RE.search(err))


def _should_retry_with_auth(err: str) -> bool:
  return bool(_is_auth_or_not_found(err) or _RATE_LIMIT_RE.search(err))


class RepoError(Exception):
  """Raised when a git or repository-host operation fails."""


@dataclasses.dataclass(frozen=True)
class RepoRef:
  """A repository identified by the user.

  Attributes:
    clone_url: HTTPS clone URL without credentials.
    full_name: `owner/repo` for GitHub repositories, else the URL.
    github: Whether the repository is hosted on github.com.
  """

  clone_url: str
  full_name: str
  github: bool

  @classmethod
  def parse(cls, spec: str) -> "RepoRef":
    """Parses `owner/repo`, a github.com URL, or any HTTPS git URL."""
    if not isinstance(spec, str):
      raise RepoError("Repository must be a non-empty string.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in spec):
      raise RepoError(
          f"Unsupported repository {spec!r}: control characters are not allowed."
      )
    text = spec.strip()
    if not text or any(ch.isspace() for ch in text):
      raise RepoError(
          "Repository must be a non-empty string without whitespace."
      )
    if text.startswith("-"):
      raise RepoError(
          f"Unsupported repository {spec!r}: cannot start with '-'."
      )
    match = _OWNER_REPO_RE.match(text)
    if match:
      owner, name = match.groups()
      if (
          owner.startswith("-")
          or name.startswith("-")
          or owner in (".", "..")
          or name in (".", "..")
      ):
        raise RepoError(
            f"Unsupported repository {spec!r}: owner and repo must not start"
            " with '-'."
        )
      return cls(f"https://github.com/{owner}/{name}.git", f"{owner}/{name}", True)
    gh = re.match(
        r"^(?:https://|git@)github\.com[/:]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$",
        text,
        re.IGNORECASE,
    )
    if gh:
      owner, name = gh.groups()
      if (
          owner.startswith("-")
          or name.startswith("-")
          or owner in (".", "..")
          or name in (".", "..")
      ):
        raise RepoError(
            f"Unsupported repository {spec!r}: owner and repo must not start"
            " with '-'."
        )
      return cls(f"https://github.com/{owner}/{name}.git", f"{owner}/{name}", True)
    parsed = urllib.parse.urlparse(text)
    if (
        parsed.scheme == "https"
        and parsed.hostname
        and parsed.username is None
        and parsed.password is None
        and "@" not in parsed.netloc
        and not parsed.params
        and not parsed.query
        and not parsed.fragment
        and "?" not in text
        and "#" not in text
        and parsed.path.strip("/")
    ):
      return cls(text, text, False)
    raise RepoError(
        f"Unsupported repository {spec!r}: use 'owner/repo' or an HTTPS URL"
        " without embedded credentials."
    )


class GitClient:
  """Thin wrapper around the `git` CLI with anonymous-first public cloning."""

  def __init__(
      self,
      token: str = "",
      author_name: str = "CodeMender Bot",
      author_email: str = "codemender-bot@users.noreply.github.com",
  ) -> None:
    # Strip trailing newlines/whitespace (e.g. Secret Manager values stored via `echo`).
    self._token = (token or "").strip()
    self._author_name = author_name
    self._author_email = author_email

  def _auth_args(self, repo: RepoRef) -> list[str]:
    if not self._token or not repo.github:
      return []
    basic = base64.b64encode(f"x-access-token:{self._token}".encode()).decode()
    return ["-c", f"http.https://github.com/.extraHeader=Authorization: Basic {basic}"]

  def _redact(self, text: str) -> str:
    if not self._token:
      return text
    redacted = text.replace(self._token, "***")
    basic = base64.b64encode(f"x-access-token:{self._token}".encode()).decode()
    return redacted.replace(basic, "***")

  def _git_env(self) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in _STRIPPED_GIT_ENV_KEYS
        and not k.startswith("GIT_CONFIG_KEY_")
        and not k.startswith("GIT_CONFIG_VALUE_")
    }
    env.update({
        "GIT_TERMINAL_PROMPT": "0",
        "GCM_INTERACTIVE": "never",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": self._author_name,
        "GIT_AUTHOR_EMAIL": self._author_email,
        "GIT_COMMITTER_NAME": self._author_name,
        "GIT_COMMITTER_EMAIL": self._author_email,
    })
    return env

  def _auth_hint(self, err: str, repo: RepoRef, *, used_auth: bool) -> str:
    """Explains a credential or visibility failure without exposing tokens."""
    name = repo.full_name
    if _AUTH_FAILURE_RE.search(err):
      if not repo.github:
        return (
            f" [{name} needs credentials. Only github.com repositories are"
            " authenticated with GITHUB_TOKEN.]"
        )
      if not self._token:
        return (
            f" [{name} appears to be private or does not exist; public"
            " github.com repositories clone anonymously without credentials."
            " If this repo is private, set the GITHUB_TOKEN secret (re-run"
            " deploy.sh with GITHUB_TOKEN=<token>) using a token that can read"
            " it.]"
        )
      if used_auth:
        return (
            " [Anonymous clone failed and GitHub rejected the configured"
            f" GITHUB_TOKEN for {name}. Verify the repository is public or"
            " rotate the GITHUB_TOKEN secret (invalid, expired, or revoked).]"
        )
    if _NOT_FOUND_RE.search(err) and repo.github:
      if used_auth:
        return (
            " [Anonymous clone and the configured GITHUB_TOKEN could not see"
            f" {name}. Check the repository name and token access ('repo' scope"
            " for a classic token, or Contents: Read for a fine-grained"
            " token).]"
        )
      if not self._token:
        return (
            f" [{name} was not found anonymously. Check the repository name,"
            " or set the GITHUB_TOKEN secret if the repository is private.]"
        )
    return ""

  def _git(
      self,
      args: Sequence[str],
      *,
      cwd: Optional[Path] = None,
      repo: Optional[RepoRef] = None,
      use_auth: bool = True,
      input_bytes: Optional[bytes] = None,
      include_hint: bool = True,
  ) -> str:
    auth_args = self._auth_args(repo) if (repo and use_auth) else []
    cmd = ["git", *_ISOLATED_GIT_CONFIG, *auth_args, *args]
    run_kwargs: dict[str, Any] = {
        "cwd": str(cwd) if cwd else None,
        "capture_output": True,
        "timeout": _GIT_TIMEOUT_SECONDS,
        "env": self._git_env(),
        "check": False,
        "shell": False,
    }
    if input_bytes is not None:
      run_kwargs["input"] = input_bytes
    else:
      run_kwargs["stdin"] = subprocess.DEVNULL
    res = subprocess.run(cmd, **run_kwargs)
    if res.returncode != 0:
      err = self._redact(res.stderr.decode("utf-8", "replace"))
      hint = (
          self._auth_hint(err, repo, used_auth=bool(auth_args))
          if (repo and include_hint)
          else ""
      )
      raise RepoError(
          f"git {args[0]} failed (exit {res.returncode}): {err.strip()}{hint}"
      )
    return res.stdout.decode("utf-8", "replace").strip()

  def _run_read_remote(
      self,
      args: Sequence[str],
      *,
      repo: RepoRef,
      cwd: Optional[Path] = None,
      cleanup_dir: Optional[Path] = None,
  ) -> str:
    """Runs a read-only remote git command anonymously first.

    Public repositories never send credentials, avoiding failures from stale,
    expired, revoked, or wrong-scope tokens as well as ambient credential
    helpers. Only retries with `GITHUB_TOKEN` when the anonymous attempt fails
    with an auth, not-found (GitHub's response for private repos), or
    rate-limit error.
    """
    try:
      return self._git(
          args, cwd=cwd, repo=repo, use_auth=False, include_hint=False
      )
    except RepoError as anon_err:
      raw_err = str(anon_err)
      if self._token and repo.github and _should_retry_with_auth(raw_err):
        logger.info(
            "Anonymous git %s for %s required auth or hit a rate limit;"
            " retrying with configured GITHUB_TOKEN.",
            args[0],
            repo.full_name,
        )
        if cleanup_dir is not None:
          shutil.rmtree(cleanup_dir, ignore_errors=True)
        return self._git(
            args, cwd=cwd, repo=repo, use_auth=True, include_hint=True
        )
      hint = self._auth_hint(raw_err, repo, used_auth=False)
      if hint:
        raise RepoError(f"{raw_err}{hint}") from None
      raise

  def clone(
      self,
      repo: RepoRef,
      dest: Path,
      ref: str = "",
      *,
      depth: Optional[int] = 2,
  ) -> str:
    """Clones `repo` at `ref` (branch, tag or SHA; default branch if empty).

    Attempts an unauthenticated clone/fetch first so public repositories never
    require credentials or fail due to stale tokens. Uses `--depth 2` by default
    so differential scans (`HEAD~1`) resolve cleanly, falling back to a full
    clone/fetch if shallow fails for a non-auth reason.

    Returns:
      The checked-out commit SHA.
    """
    dest.parent.mkdir(parents=True, exist_ok=True)
    ref = (ref or "").strip()
    if ref.startswith("-"):
      raise RepoError(f"Invalid git ref {ref!r}: cannot start with '-'.")
    depth_args = ["--depth", str(depth)] if depth is not None else []
    if ref and not _SHA_RE.match(ref):
      try:
        self._run_read_remote(
            ["clone", *depth_args, "--branch", ref, "--", repo.clone_url, str(dest)],
            repo=repo,
            cleanup_dir=dest,
        )
      except RepoError as exc:
        if not depth_args or _is_auth_or_not_found(str(exc)):
          raise
        shutil.rmtree(dest, ignore_errors=True)
        self._run_read_remote(
            ["clone", "--branch", ref, "--", repo.clone_url, str(dest)],
            repo=repo,
            cleanup_dir=dest,
        )
    elif ref and len(ref) == 40:
      # Shallow fetch of an exact commit; fall back to a full fetch for hosts
      # that do not allow fetching unadvertised SHAs.
      dest.mkdir(parents=True, exist_ok=True)
      self._git(["init", "-q"], cwd=dest)
      self._git(["remote", "add", "--", "origin", repo.clone_url], cwd=dest)
      try:
        self._run_read_remote(
            ["fetch", *depth_args, "origin", "--", ref], cwd=dest, repo=repo
        )
      except RepoError as exc:
        if _is_auth_or_not_found(str(exc)):
          raise
        self._run_read_remote(["fetch", "origin"], cwd=dest, repo=repo)
      self._git(["checkout", "-q", "--detach", ref, "--"], cwd=dest)
    elif not ref:
      try:
        self._run_read_remote(
            ["clone", *depth_args, "--", repo.clone_url, str(dest)],
            repo=repo,
            cleanup_dir=dest,
        )
      except RepoError as exc:
        if not depth_args or _is_auth_or_not_found(str(exc)):
          raise
        shutil.rmtree(dest, ignore_errors=True)
        self._run_read_remote(
            ["clone", "--", repo.clone_url, str(dest)],
            repo=repo,
            cleanup_dir=dest,
        )
    else:
      self._run_read_remote(
          ["clone", "--", repo.clone_url, str(dest)],
          repo=repo,
          cleanup_dir=dest,
      )
      self._git(["checkout", "--detach", ref, "--"], cwd=dest)
    return self.head_sha(dest)

  def head_sha(self, repo_dir: Path) -> str:
    return self._git(["rev-parse", "HEAD"], cwd=repo_dir)

  def current_branch(self, repo_dir: Path) -> str:
    try:
      return self._git(["symbolic-ref", "--short", "-q", "HEAD"], cwd=repo_dir)
    except RepoError:
      return ""

  def apply_and_push(
      self,
      repo: RepoRef,
      repo_dir: Path,
      *,
      base_sha: str,
      branch: str,
      patch: bytes,
      message: str,
  ) -> str:
    """Creates `branch` at `base_sha`, applies `patch`, commits and pushes.

    The clone must contain `base_sha` (a full clone, or a shallow clone of it).
    `branch` is bot-owned (`codemender/fix-*`), so it is force-pushed to make
    retries idempotent.

    Returns:
      The new commit SHA.
    """
    if base_sha.startswith("-") or branch.startswith("-"):
      raise RepoError("Invalid git ref or branch name: cannot start with '-'.")
    self._git(["checkout", "-B", branch, base_sha, "--"], cwd=repo_dir)
    self._git(["apply", "--index", "--whitespace=nowarn", "-"], cwd=repo_dir,
              input_bytes=patch)
    self._git(["commit", "-m", message], cwd=repo_dir)
    self._git(["push", "--force", "origin", "--", f"HEAD:refs/heads/{branch}"],
              cwd=repo_dir, repo=repo, use_auth=True)
    return self.head_sha(repo_dir)


def package_snapshot(repo_dir: Path, tarball: Path) -> None:
  """Writes a `tar.gz` of `repo_dir` (including `.git`) for the sandbox job."""
  tarball.parent.mkdir(parents=True, exist_ok=True)

  def _filter(member: tarfile.TarInfo) -> Optional[tarfile.TarInfo]:
    parts = member.name.replace("\\", "/").split("/")
    if any(p in _TAR_EXCLUDES for p in parts):
      return None
    return member

  with tarfile.open(tarball, "w:gz") as tar:
    tar.add(str(repo_dir), arcname=".", filter=_filter)


class GitHubClient:
  """Minimal GitHub REST client for opening fix pull requests."""

  def __init__(self, token: str, api_url: str = "https://api.github.com") -> None:
    self._token = (token or "").strip()
    self._api = api_url.rstrip("/")

  def default_branch(self, full_name: str) -> str:
    data = self._request("GET", f"/repos/{full_name}", allow_anonymous=True)
    return str(data.get("default_branch") or "main")

  def open_pull_request(
      self, full_name: str, *, head: str, base: str, title: str, body: str
  ) -> str:
    """Opens (or returns the existing) PR for `head` -> `base`; returns its URL."""
    owner = full_name.split("/", 1)[0]
    existing = self._request(
        "GET", f"/repos/{full_name}/pulls",
        params={"head": f"{owner}:{head}", "base": base, "state": "open"},
    )
    if isinstance(existing, list) and existing:
      return str(existing[0].get("html_url", ""))
    data = self._request(
        "POST", f"/repos/{full_name}/pulls",
        json={"title": title, "head": head, "base": base, "body": body},
    )
    return str(data.get("html_url", ""))

  def _request(
      self, method: str, path: str, *, allow_anonymous: bool = False, **kwargs
  ):
    if not self._token and not allow_anonymous:
      raise RepoError("GITHUB_TOKEN is required to open pull requests.")
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if self._token:
      headers["Authorization"] = f"Bearer {self._token}"
    resp = requests.request(
        method,
        f"{self._api}{path}",
        headers=headers,
        timeout=30,
        **kwargs,
    )
    if resp.status_code >= 300:
      raise RepoError(
          f"GitHub {method} {path} failed ({resp.status_code}): {resp.text[:300]}"
      )
    return resp.json()
