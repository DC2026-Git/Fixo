"""Work out what a website is built with, so Fixo edits the right kind of file.

Detection only reads file names and a few manifest files from the working copy. It never decides
what may be changed (security.py does that); it gives the AI the right advice for the technology
and tells the person on screen what Fixo recognised. An unknown stack is fine: Fixo then works
from the files it finds.
"""
from __future__ import annotations

import json

# name -> advice for the AI on where SEO lives in that technology
GUIDES = {
    "WordPress": "Tags printed by the theme are in header.php, functions.php and the template files (a block theme uses "
                 "templates/*.html, parts/*.html and theme.json). Page text, titles, meta descriptions, image alt text in "
                 "posts and Yoast / Rank Math settings live in the database: use add_action with ready-to-paste text and the "
                 "exact admin screen. Prefer a child theme when there is one; changes to a bought theme are lost on update.",
    "Laravel": "Views are resources/views/**/*.blade.php. Put shared tags in the layout with @yield / @section and set them "
               "per page. Print values with {{ }}, never {!! !!}. routes/ and app/ are application code: leave them alone.",
    "CodeIgniter": "Views are application/views (v3) or app/Views (v4). Fix the header or layout view and pass per-page "
                   "values the way the other views already do. Escape with esc() or html_escape().",
    "Symfony / Twig": "Templates are templates/**/*.twig. Use {% block title %} and {% block meta %} overrides per page.",
    "Drupal": "Theme templates are *.html.twig. Page text and Metatag settings live in the database: use add_action.",
    "Joomla": "Tags come from templates/<name>/index.php. Article text and metadata live in the database: use add_action.",
    "Magento": "Theme files are app/design/**/*.phtml and layout *.xml. Product and CMS text is in the database: use add_action.",
    "PHP": "Find the shared header / footer include and check how each page passes its title and description to it. If every "
           "page shares one title, fix the include so that it prints an escaped per-page variable with a sensible default, "
           "then set that variable in each page.",
    "Next.js": "App Router: export metadata or generateMetadata from layout / page files, and use app/sitemap.ts and "
               "app/robots.ts. metadata exports only work in server components, so never add one to a file with 'use client'; "
               "put it in the parent layout or page. Pages Router: use next/head. Use next/image alt text and next/link.",
    "Gatsby": "Use the Head export or the existing SEO component, and gatsby-config for siteMetadata.",
    "Remix / React Router": "Use the meta and links exports of each route module.",
    "React": "This is a client-rendered app: public/index.html or index.html holds the tags every visitor and most social "
             "crawlers see. Per-route tags need the library the project already uses (react-helmet or react-helmet-async), or "
             "React 19's built-in <title> / <meta> in components (check the react version in package.json first). Never import "
             "a package that is not in package.json. If no route has its own HTML, record server rendering or prerendering as an "
             "add_action for the developer. In JSX write className, htmlFor, hrefLang, and close void tags.",
    "Nuxt": "Use useHead / useSeoMeta in pages and app.head in nuxt.config.",
    "Vue": "index.html holds the shared tags. Per-route tags need the head library already in package.json (for example "
           "@unhead/vue). Do not import a package that is not installed.",
    "Angular": "src/index.html holds shared tags; page text is in *.component.html. Per-route titles use the route 'title' "
               "property; meta tags use Angular's Meta service in the component.",
    "SvelteKit / Svelte": "Use <svelte:head> in +page.svelte / +layout.svelte; shared tags are in src/app.html.",
    "Astro": "Fix the layout in src/layouts and pass title / description as props; articles are in src/content.",
    "Shopify": "Shared tags are in layout/theme.liquid and snippets/. Product, collection and page SEO text is in the Shopify "
               "admin: use add_action.",
    "Static site generator": "Edit the layouts and content source files (front matter title / description), never the generated folder.",
    "Django / Flask": "Edit the HTML templates (templates/**). Python files are application code Fixo cannot change: use add_action.",
    "Ruby on Rails": "Edit app/views/**/*.erb. Use content_for blocks as the layout already does. Ruby files are off limits.",
    "ASP.NET": "Edit the Razor views (Views/**/*.cshtml, Pages/**), with ViewData[\"Title\"] as the layout expects. C# files are off limits.",
    "Java (JSP / templates)": "Edit the .jsp, .ftl or Thymeleaf .html templates. Java files are off limits.",
    "Compiled JavaScript app": "Only the built output is here, not the source. Do not edit bundles. index.html, robots.txt and "
                               "sitemap.xml can be fixed here, but the next deployment will overwrite them, so say so and add an "
                               "add_action to make the same change in the source project. Everything rendered by JavaScript "
                               "must be fixed in the source: use add_action.",
    "HTML": "Each page is its own file, so shared tags have to be fixed page by page: one proposal per file.",
}


def _json(ws, rel: str) -> dict:
    try:
        p = ws.resolve(rel)
        if p.is_file() and p.stat().st_size < 400_000:
            data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
            return data if isinstance(data, dict) else {}
    except Exception:  # a broken manifest just means "unknown"
        pass
    return {}


def detect(ws) -> list[str]:
    """Names of the technologies found, most specific first. Never empty."""
    files = [ws.rel(f) for f in ws.iter_files()]
    lower = [f.lower() for f in files]
    names = {f.rsplit("/", 1)[-1] for f in lower}
    found: list[str] = []

    def add(name: str, when: bool) -> bool:
        if when and name not in found:
            found.append(name)
        return when

    def has(*needles: str) -> bool:
        return any(n in "/" + f for f in lower for n in needles)

    def ext(*exts: str) -> bool:
        return any(f.endswith(exts) for f in lower)

    deps: set[str] = set()
    php_deps: set[str] = set()
    for f in files:
        base = f.rsplit("/", 1)[-1]
        if base == "package.json":
            d = _json(ws, f)
            for key in ("dependencies", "devDependencies"):
                deps |= set(d.get(key) or {})
        elif base == "composer.json":
            php_deps |= set(_json(ws, f).get("require") or {})

    # JavaScript frameworks, from package.json
    add("Next.js", "next" in deps)
    add("Gatsby", "gatsby" in deps)
    add("Remix / React Router", any(d.startswith(("@remix-run/", "@react-router/")) for d in deps))
    if not found:
        add("React", "react" in deps or (not deps and ext(".jsx", ".tsx")))
    if not add("Nuxt", "nuxt" in deps):
        add("Vue", "vue" in deps or (not deps and ext(".vue")))
    add("Angular", "@angular/core" in deps)
    add("SvelteKit / Svelte", "svelte" in deps or "@sveltejs/kit" in deps)
    add("Astro", "astro" in deps)
    add("Static site generator", "@11ty/eleventy" in deps or "_config.yml" in names
        or bool({"hugo.toml", "hugo.yaml", "hugo.json"} & names))

    # PHP and other server-side stacks
    wp = has("/wp-content/", "/wp-login.php", "/wp-load.php") or ("functions.php" in names and "style.css" in names) \
        or {"theme.json", "style.css"} <= names
    php = [add("WordPress", wp),
           add("Laravel", "laravel/framework" in php_deps or ext(".blade.php")),
           add("CodeIgniter", "codeigniter4/framework" in php_deps or has("/application/views/", "/app/views/") and ext(".php")
               and not ext(".blade.php")),
           add("Drupal", any(d.startswith("drupal/") for d in php_deps) or ext(".html.twig") and ext(".theme", ".info.yml")),
           add("Joomla", "templatedetails.xml" in names),
           add("Magento", ext(".phtml") and has("/app/design/", "/magento_"))]
    if not any(php):
        add("Symfony / Twig", any(d.startswith("symfony/") for d in php_deps) or ext(".twig"))
        add("PHP", ext(".php", ".phtml"))
    add("Shopify", any(f.endswith("layout/theme.liquid") for f in lower))
    add("Django / Flask", "manage.py" in names or ext(".jinja", ".j2") or (ext(".py") and has("/templates/")))
    add("Ruby on Rails", ext(".erb") and has("/app/views/"))
    add("ASP.NET", ext(".cshtml", ".razor", ".aspx"))
    add("Java (JSP / templates)", ext(".jsp", ".jspx", ".ftl"))

    if not found and ext(".html", ".htm"):
        # A built single-page app: an almost empty page, an app root, and hashed bundles.
        for f in files:
            if f.lower().rsplit("/", 1)[-1] != "index.html":
                continue
            try:
                html = ws.resolve(f).read_text(encoding="utf-8", errors="replace")[:200_000]
            except OSError:
                continue
            if any(m in html for m in ('id="root"', 'id="app"', "id=root", "id=app", "<app-root")) and "<script" in html:
                add("Compiled JavaScript app", True)
                break
        else:
            add("HTML", True)
    return found or ["Unrecognised"]


def advice(stack: list[str]) -> str:
    lines = [f"- {s}: {GUIDES[s]}" for s in stack if s in GUIDES]
    return "\n".join(lines) or ("- Not a stack Fixo knows by name. Find the template, layout or content file that produces the "
                                "page and follow the conventions of the files around it.")
