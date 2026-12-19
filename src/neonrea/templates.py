"""Original architecture suggestion templates.

Each template is generic advice for an *independent* implementation. A template is
selected when at least one of its trigger groups has findings, and the resulting
suggestion cites exactly those findings. Templates never describe how to reproduce
the observed interface, text, layout, levels or assets.

Trigger groups produced by the analyzer:
  nav, layout, forms, auth, a11y, deps, http_headers, client_render, architecture
Unknown group keys (for example future "repo_*" groups) are ignored unless a
template names them.
"""

from __future__ import annotations

from dataclasses import dataclass
from string import Formatter

CATEGORIES = ("architecture", "security", "accessibility", "dependencies", "operations", "privacy")


@dataclass(frozen=True)
class SuggestionTemplate:
    id: str
    title: str
    detail: str
    triggers: tuple[str, ...]
    checklist: tuple[str, ...]
    category: str

    def render_detail(self, context: dict) -> str:
        return self.detail.format_map(_Defaulting(context))


class _Defaulting(dict):
    """Leaves unknown placeholders readable instead of raising."""

    def __missing__(self, key: str) -> str:
        return "an unknown number of"


def placeholders(text: str) -> set[str]:
    return {name for _, name, _, _ in Formatter().parse(text) if name}


# Order is the report order. Append new templates at the end so existing suggestion
# ids (S01, S02, ...) stay stable for the same findings.
TEMPLATES: tuple[SuggestionTemplate, ...] = (
    SuggestionTemplate(
        id="ia.own-routes",
        title="Design your own information architecture",
        detail="Plan routes from your product's own goals. The observed site has {page_count} page(s), which only indicates scale; do not reuse its page names, copy or layout.",
        triggers=("nav",),
        checklist=(
            "List the tasks your users need to complete before naming any page.",
            "Draft a route map from those tasks and review it with real users or stakeholders.",
            "Give every route a stable, descriptive URL you are willing to support long term.",
            "Write your own page titles and labels in your product's voice.",
        ),
        category="architecture",
    ),
    SuggestionTemplate(
        id="ui.semantic-landmarks",
        title="Use semantic landmarks consistently",
        detail="Give every page header, nav, main and footer regions so assistive technology can navigate. Write your own markup and styles.",
        triggers=("layout",),
        checklist=(
            "Create one shared page shell with header, nav, main and footer regions.",
            "Ensure each page has exactly one main region and a skip link to it.",
            "Add a test that fails when a page renders without its main landmark.",
        ),
        category="accessibility",
    ),
    SuggestionTemplate(
        id="forms.server-validation",
        title="Build forms with server-side validation",
        detail="Define fields from your own data model. Validate on the server, protect state-changing requests against CSRF, and never pre-fill sensitive fields.",
        triggers=("forms",),
        checklist=(
            "Derive each field and its constraints from your own data model.",
            "Validate every submission on the server, even when the client validates too.",
            "Require a CSRF token or same-site protections on state-changing requests.",
            "Return errors next to the field they concern, in text and not only colour.",
        ),
        category="security",
    ),
    SuggestionTemplate(
        id="auth.vetted-library",
        title="Use a vetted authentication library",
        detail="Do not write credential handling yourself. Use a maintained, licensed library with rate limiting and secure password hashing.",
        triggers=("auth",),
        checklist=(
            "Choose a maintained authentication library with a compatible license.",
            "Store passwords only with a modern adaptive hash such as Argon2id or bcrypt.",
            "Rate-limit sign-in attempts per account and per client.",
            "Offer multi-factor authentication and a safe account-recovery flow.",
        ),
        category="security",
    ),
    SuggestionTemplate(
        id="a11y.fix-gaps",
        title="Fix accessibility gaps in your own build",
        detail="Add alt text, a lang attribute and labeled inputs from the start; check with an accessibility linter.",
        triggers=("a11y",),
        checklist=(
            "Set the document language on every page template.",
            "Write meaningful alt text for informative images and empty alt for decorative ones.",
            "Associate a visible label with every input.",
            "Run an automated accessibility check in CI and test key flows with a keyboard.",
        ),
        category="accessibility",
    ),
    SuggestionTemplate(
        id="deps.licensed-pinned",
        title="Choose and record licensed dependencies",
        detail="Pick dependencies for your own needs, pin their versions, and record each license; self-host where privacy matters. Do not copy the observed bundles.",
        triggers=("deps",),
        checklist=(
            "Write down the need each dependency meets before adding it.",
            "Pin exact versions with a lockfile and review updates deliberately.",
            "Record each dependency's license and keep a third-party notices file.",
            "Self-host fonts and scripts where third-party requests would leak user data.",
        ),
        category="dependencies",
    ),
    SuggestionTemplate(
        id="sec.headers-policy",
        title="Set security headers deliberately",
        detail="Decide your own Content-Security-Policy, HSTS, framing and referrer policies and test them; the observed values are not a baseline to copy.",
        triggers=("http_headers",),
        checklist=(
            "Start from a restrictive Content-Security-Policy and relax it only with a recorded reason.",
            "Serve everything over HTTPS and enable HSTS once that is stable.",
            "Set framing, referrer and content-type-sniffing policies explicitly.",
            "Mark session cookies Secure, HttpOnly and SameSite, and add a test that checks the headers.",
        ),
        category="security",
    ),
    SuggestionTemplate(
        id="arch.client-routing",
        title="Plan client-side routing and rendering on purpose",
        detail="If you render on the client, give each route a real URL, handle direct loads, and keep a server-rendered or static fallback for content that must be indexable.",
        triggers=("client_render",),
        checklist=(
            "Map every client route to a URL that loads correctly on a direct request.",
            "Provide a server-rendered or static fallback for content that must be indexable.",
            "Show a useful message when scripts fail to load.",
            "Manage focus and the document title on each route change.",
        ),
        category="architecture",
    ),
    SuggestionTemplate(
        id="arch.fit-requirements",
        title="Pick an architecture for your requirements",
        detail="The inferred rendering model is a data point, not a template. Choose server-rendered, static or client-rendered based on your content and team.",
        triggers=("architecture",),
        checklist=(
            "List your content types, how often each changes and who edits it.",
            "Compare server-rendered, static and client-rendered options against that list.",
            "Record the decision and its trade-offs in an architecture decision record.",
        ),
        category="architecture",
    ),
    # --- added templates (appended to keep earlier ids stable) ----------
    SuggestionTemplate(
        id="ops.route-tests-observability",
        title="Test and observe your own routes",
        detail="Treat each of your planned routes as something to verify and monitor. The {page_count} observed page(s) only indicate scale; build your test list from your own route map.",
        triggers=("nav", "architecture"),
        checklist=(
            "Add a smoke test that loads every route you define and checks its status.",
            "Add a link checker to CI so broken internal links fail the build.",
            "Log requests with a request id and without personal data.",
            "Track error rates and response times per route and alert on regressions.",
        ),
        category="operations",
    ),
    SuggestionTemplate(
        id="privacy.data-minimization",
        title="Collect only the data you need",
        detail="For every form you design, justify each field against a purpose of your own and decide how long its data is kept before you build it.",
        triggers=("forms",),
        checklist=(
            "Write the purpose of each field; drop fields that have none.",
            "Set a retention period for submitted data and automate deletion.",
            "Keep submitted values out of logs, analytics and error reports.",
            "Explain near the form what is collected and why.",
        ),
        category="privacy",
    ),
    SuggestionTemplate(
        id="ops.performance-budget",
        title="Set a performance budget for your own assets",
        detail="Decide size and request limits for your own pages before choosing libraries, and enforce them automatically.",
        triggers=("deps",),
        checklist=(
            "Set a byte and request budget per page type.",
            "Measure bundle sizes in CI and fail when a budget is exceeded.",
            "Load non-critical scripts lazily and compress text assets.",
        ),
        category="operations",
    ),
)


def select(groups: dict[str, list[str]], context: dict) -> list[tuple[SuggestionTemplate, list[str]]]:
    """Return (template, based_on finding ids) for every template whose triggers have findings.

    Order follows TEMPLATES; finding ids keep trigger order and are de-duplicated.
    Group keys no template names are ignored.
    """
    selected: list[tuple[SuggestionTemplate, list[str]]] = []
    for tpl in TEMPLATES:
        based_on: list[str] = []
        for trig in tpl.triggers:
            for fid in groups.get(trig) or []:
                if fid and fid not in based_on:
                    based_on.append(fid)
        if based_on:
            selected.append((tpl, based_on))
    return selected
