(()=>{"use strict";const amazon=location.hostname.endsWith("amazon.in"),flipkart=location.hostname.endsWith("flipkart.com");if(!amazon&&!flipkart)return;
const path=location.pathname.toLowerCase();if(/checkout|payment|pay|gp\/buy|order-confirm|thank.?you/.test(path))return;
const txt=s=>document.querySelector(s)?.textContent?.replace(/\s+/g," ").trim()||"",meta=s=>document.querySelector(s)?.getAttribute("content")?.trim()||"";
function title(){return amazon?txt("#productTitle")||meta('meta[property="og:title"]'):txt("span.B_NuCI")||txt("h1")||meta('meta[property="og:title"]');}
function category(){const crumbs=[...document.querySelectorAll("nav a,#wayfinding-breadcrumbs_container a,.a-breadcrumb a,._2whKao a")].map(n=>n.textContent?.trim()).filter(Boolean).slice(0,5);return crumbs.join(" / ").slice(0,180)||"Uncategorized";}
function priceBucket(){const raw=amazon?txt(".a-price .a-offscreen"):txt("div._30jeq3");const value=Number((raw.match(/[\d,.]+/)||[""])[0].replace(/,/g,""));if(!Number.isFinite(value)||value<=0)return"unknown";const min=Math.floor(value/500)*500;return min+"-"+(min+499);}
function capture(intentType){const query=new URL(location.href).searchParams.get(amazon?"k":"q")||"";const signal={brand:(meta('meta[property="product:brand"]')||txt("#bylineInfo")).slice(0,100),productTitle:title().slice(0,220),priceBucket:priceBucket(),platform:amazon?"Amazon.in":"Flipkart",intentType,dayBucket:new Date().toISOString().slice(0,10)};if(intentType==="SEARCH")signal.searchTerms=query.slice(0,120);chrome.runtime.sendMessage({type:"DSEC_CAPTURE",category:category(),signal},()=>void chrome.runtime.lastError);}
const params=new URL(location.href).searchParams,hasQuery=params.has(amazon?"k":"q");const isSearch=amazon?(path.startsWith("/s")&&hasQuery):(hasQuery&&!title());
if(isSearch){capture("SEARCH");return;}if(title())setTimeout(()=>{if(document.visibilityState==="visible"&&title())capture("VIEW_DEEP");},5000);
})();
