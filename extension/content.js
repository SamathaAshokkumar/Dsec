(() => {
  "use strict";

  const host = location.hostname.toLowerCase();
  const amazon = host === "amazon.in" || host.endsWith(".amazon.in");
  const flipkart = host === "flipkart.com" || host.endsWith(".flipkart.com");
  if (!amazon && !flipkart) return;

  const CATEGORY_RULES = [
    { match: /smartphone|mobile phone|mobiles|cell phone/, value: "Electronics / Smartphones" },
    { match: /laptop|notebook|chromebook/, value: "Electronics / Laptops" },
    { match: /headphone|earphone|earbud|speaker|audio|soundbar/, value: "Electronics / Audio" },
    { match: /shoe|footwear|sneaker|sandal|slipper|flip flop/, value: "Footwear" },
    { match: /clothing|apparel|fashion|kurta|shirt|jeans|dress/, value: "Fashion / Clothing" },
    { match: /home|kitchen|cookware|furniture|appliance/, value: "Home & Kitchen" },
    { match: /beauty|personal care|skin care|hair care|cosmetic/, value: "Beauty & Personal Care" },
    { match: /book|novel|textbook/, value: "Books" },
  ];

  const text = (selector) => {
    for (const node of document.querySelectorAll(selector)) {
      const value = node.textContent?.replace(/\s+/g, " ").trim();
      if (value) return value;
    }
    return "";
  };
  const meta = (selector) =>
    document.querySelector(selector)?.getAttribute("content")?.trim() || "";

  function jsonLdObjects(value, output = []) {
    if (!value) return output;
    if (Array.isArray(value)) {
      value.forEach((entry) => jsonLdObjects(entry, output));
      return output;
    }
    if (typeof value !== "object") return output;
    output.push(value);
    if (value["@graph"]) jsonLdObjects(value["@graph"], output);
    if (value.mainEntity) jsonLdObjects(value.mainEntity, output);
    if (value.itemListElement) jsonLdObjects(value.itemListElement, output);
    if (value.item) jsonLdObjects(value.item, output);
    return output;
  }

  function structuredData() {
    const objects = [];
    for (const script of document.querySelectorAll('script[type="application/ld+json"]')) {
      try {
        jsonLdObjects(JSON.parse(script.textContent || ""), objects);
      } catch {
        // Ignore invalid or partial JSON-LD blocks.
      }
    }
    return objects;
  }

  function hasType(node, expected) {
    const types = Array.isArray(node?.["@type"]) ? node["@type"] : [node?.["@type"]];
    return types.some((type) => typeof type === "string" &&
      (type === expected || type.endsWith("/" + expected)));
  }

  function productData() {
    return structuredData().find((node) => hasType(node, "Product")) || null;
  }

  function breadcrumbNames() {
    const crumbs = [];
    for (const node of structuredData()) {
      if (!hasType(node, "BreadcrumbList") || !Array.isArray(node.itemListElement)) continue;
      for (const entry of node.itemListElement) {
        const item = entry?.item;
        const name = typeof item === "string" ? "" : item?.name;
        const candidate = entry?.name || name;
        if (typeof candidate === "string" && candidate.trim()) crumbs.push(candidate.trim());
      }
      if (crumbs.length) break;
    }

    if (!crumbs.length) {
      const selectors = amazon
        ? "#wayfinding-breadcrumbs_container a, .a-breadcrumb a"
        : "nav[aria-label*='breadcrumb' i] a, nav a[class*='breadcrumb' i], ._2whKao a";
      crumbs.push(...[...document.querySelectorAll(selectors)]
        .map((node) => node.textContent?.trim())
        .filter(Boolean));
    }
    return crumbs.slice(0, 8);
  }

  function canonicalCategory() {
    const joined = breadcrumbNames().join(" / ").replace(/\s+/g, " ").trim();
    const normalized = joined.toLowerCase();
    for (const rule of CATEGORY_RULES) {
      if (rule.match.test(normalized)) return rule.value;
    }
    return joined.slice(0, 180) || "Uncategorized";
  }

  function offerPrice(product) {
    const offers = product?.offers;
    const first = Array.isArray(offers) ? offers[0] : offers;
    const raw = first?.price ?? first?.lowPrice ?? first?.highPrice ?? "";
    const value = Number(String(raw).replace(/[^0-9.]/g, ""));
    return Number.isFinite(value) && value > 0 ? value : null;
  }

  function priceBucket(product) {
    const domPrice = amazon
      ? text(".a-price .a-offscreen")
      : text("[class*='Nx9bqj'], [class*='_30jeq3'], [data-testid*='price']");
    const structuredPrice = offerPrice(product);
    const domValue = Number((domPrice.match(/[0-9][0-9,.]*/) || [""])[0].replace(/,/g, ""));
    const value = structuredPrice || (Number.isFinite(domValue) && domValue > 0 ? domValue : null);
    if (!value) return "unknown";
    const min = Math.floor(value / 500) * 500;
    return min + "-" + (min + 499);
  }

  function pageTitle(product) {
    if (typeof product?.name === "string" && product.name.trim()) return product.name.trim();
    return amazon
      ? text("#productTitle") || meta('meta[property="og:title"]')
      : text("span.B_NuCI") || text("h1") || meta('meta[property="og:title"]');
  }

  function productBrand(product) {
    const brand = product?.brand;
    const value = typeof brand === "string" ? brand : brand?.name;
    if (typeof value === "string" && value.trim()) return value.trim();
    return meta('meta[property="product:brand"]') || text("#bylineInfo");
  }

  function isCheckoutPath(path) {
    return /checkout|payment|\bpay\b|gp\/buy|order-confirm|thank.?you/i.test(path);
  }

  function getRouteKind() {
    const path = location.pathname.toLowerCase();
    if (isCheckoutPath(path)) return "SKIP";
    const params = new URL(location.href).searchParams;
    const query = params.get(amazon ? "k" : "q") || "";
    const searchPage = amazon
      ? path.startsWith("/s") && Boolean(query)
      : /\/search(?:\/|$)/.test(path) && Boolean(query);
    if (searchPage) return "SEARCH";

    const product = productData();
    const productPath = amazon
      ? /\/dp\/|\/gp\/product\//.test(path)
      : /\/p\//.test(path);
    if (productPath && (pageTitle(product) || product)) return "VIEW_DEEP";
    return "SKIP";
  }

  function capture(intentType, product) {
    const params = new URL(location.href).searchParams;
    const query = params.get(amazon ? "k" : "q") || "";
    const isSearch = intentType === "SEARCH";
    const signal = {
      brand: isSearch ? "" : productBrand(product).slice(0, 100),
      productTitle: isSearch ? "" : pageTitle(product).slice(0, 220),
      priceBucket: isSearch ? "unknown" : priceBucket(product),
      platform: amazon ? "Amazon.in" : "Flipkart",
      intentType,
      dayBucket: new Date().toISOString().slice(0, 10),
    };
    if (intentType === "SEARCH") signal.searchTerms = query.slice(0, 120);
    chrome.runtime.sendMessage({
      type: "DSEC_CAPTURE",
      category: canonicalCategory(),
      signal,
    }, () => void chrome.runtime.lastError);
  }

  let lastHref = "";
  let pendingTimer = null;

  function checkRoute() {
    const href = location.href;
    if (href === lastHref) return;
    lastHref = href;
    if (pendingTimer !== null) {
      clearTimeout(pendingTimer);
      pendingTimer = null;
    }

    const kind = getRouteKind();
    if (kind === "SKIP") return;
    if (kind === "SEARCH") {
      capture("SEARCH", null);
      return;
    }

    const routeAtSchedule = href;
    pendingTimer = setTimeout(() => {
      pendingTimer = null;
      if (location.href !== routeAtSchedule || document.visibilityState !== "visible") return;
      const product = productData();
      if (getRouteKind() === "VIEW_DEEP") capture("VIEW_DEEP", product);
    }, 5_000);
  }

  window.addEventListener("popstate", checkRoute);
  window.addEventListener("hashchange", checkRoute);
  const observer = new MutationObserver(checkRoute);
  if (document.documentElement) {
    observer.observe(document.documentElement, { childList: true, subtree: true });
  }
  const routePoll = setInterval(checkRoute, 750);
  window.addEventListener("pagehide", () => {
    if (pendingTimer !== null) clearTimeout(pendingTimer);
    clearInterval(routePoll);
    observer.disconnect();
  }, { once: true });

  checkRoute();
})();
