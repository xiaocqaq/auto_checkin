"""Sub2API password login works with optional Turnstile on the real page flow."""
import json
from types import SimpleNamespace

import httpx
import pytest

from panel import browser_login, sub2api
from panel.newapi import Login


@pytest.fixture
def login_page(monkeypatch):
	state = SimpleNamespace(challenge=False, token=True, submitted=False, closed=False, clicks=0, token_reads=0, fields={})

	class Locator:
		@property
		def first(self):
			return self

		async def count(self):
			return int(state.challenge)

		async def bounding_box(self):
			return {"x": 0, "y": 0, "height": 50} if state.challenge else None

		async def click(self, **kwargs):
			assert state.fields == {"#email": "user@test", "#password": "password"}
			assert not state.challenge or (state.token and state.clicks)
			state.submitted = True

	class Page:
		url = "https://native.test/login"
		mouse = None

		async def goto(self, *args, **kwargs):
			pass

		async def wait_for_selector(self, *args, **kwargs):
			pass

		def locator(self, selector):
			return Locator()

		async def evaluate(self, script):
			if "localStorage" in script:
				assert state.submitted
				return {"access_token": "fresh-access", "refresh_token": "fresh-refresh", "user": "{}"}
			state.token_reads += 1
			return "challenge-token-long-enough" if state.challenge and state.token and state.clicks else None

		async def fill(self, selector, value):
			state.fields[selector] = value

		def get_by_role(self, *args, **kwargs):
			return Locator()

		async def click(self, *args, **kwargs):
			state.clicks += 1

	page = Page()
	page.mouse = page

	class Context:
		async def new_page(self):
			return page

		async def close(self):
			state.closed = True

	async def launch(*args, **kwargs):
		return Context()

	async def noop(*args, **kwargs):
		pass

	monkeypatch.setattr(browser_login, "launch_login_context", launch)
	monkeypatch.setattr(browser_login, "prepare_browser_page", noop)
	monkeypatch.setattr(sub2api.asyncio, "sleep", noop)
	return state


@pytest.mark.parametrize("challenge", [False, True], ids=["plain-login", "turnstile-login"])
@pytest.mark.parametrize("already_claimed", [False, True], ids=["claim", "already-today"])
async def test_password_login_continues_to_checkin(login_page, monkeypatch, challenge, already_claimed):
	login_page.challenge = challenge
	claimed = already_claimed
	posts = []

	def handler(request):
		nonlocal claimed
		assert request.headers["authorization"] == "Bearer fresh-access"
		if request.method == "POST":
			assert request.url.path == "/api/v1/check-in"
			assert not claimed
			assert json.loads(request.content) == {"turnstile_token": ""}
			posts.append(request.url.path)
			claimed = True
			return httpx.Response(200, json={"data": {"reward_amount": 1.5}})
		assert request.url.path == "/api/v1/check-in/status"
		return httpx.Response(200, json={"data": {"enabled": True, "checked_in_today": claimed, "free_balance": 9.75 if claimed else 8.25}})

	real_client = httpx.AsyncClient
	monkeypatch.setattr(sub2api, "_client", lambda base, token=None: real_client(base_url=base, headers={"Authorization": f"Bearer {token}"}, transport=httpx.MockTransport(handler)))
	result = await sub2api.check_in(Login(base_url="https://native.test", username="user@test", password="password"))
	assert result.success, result.error
	assert result.checked_in is (not already_claimed)
	assert result.access_token == "fresh-access"
	assert result.session == "fresh-refresh"
	assert len(posts) == int(not already_claimed)
	assert login_page.submitted and login_page.closed
	assert bool(login_page.token_reads) is challenge


async def test_present_but_failed_turnstile_never_submits_password(login_page):
	login_page.challenge = True
	login_page.token = False
	with pytest.raises(RuntimeError, match="Turnstile 未通过"):
		await sub2api.browser_login("https://native.test", "user@test", "password", "test")
	assert not login_page.submitted
	assert login_page.closed
