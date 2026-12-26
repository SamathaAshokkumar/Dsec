import {countSignals,purgeExpired,saveSignal,wipeVault} from "./vault.js";
const ALARM="dsec-purge-expired";
async function ensureAlarm(){if(!(await chrome.alarms.get(ALARM)))chrome.alarms.create(ALARM,{delayInMinutes:1,periodInMinutes:360});}
chrome.runtime.onInstalled.addListener(()=>{void ensureAlarm();void purgeExpired().catch(()=>{});});
chrome.runtime.onStartup.addListener(()=>{void ensureAlarm();void purgeExpired().catch(()=>{});});
chrome.alarms.onAlarm.addListener(a=>{if(a.name===ALARM)void purgeExpired().catch(()=>{});});
chrome.runtime.onMessage.addListener((m,_sender,reply)=>{
 (async()=>{if(m?.type==="DSEC_CAPTURE"){const prefs=await chrome.storage.local.get("trackingEnabled");if(prefs.trackingEnabled!==true)return{ok:false,reason:"tracking_disabled"};return{ok:true,id:await saveSignal(m.category,m.signal)};}if(m?.type==="DSEC_STATS")return{ok:true,count:await countSignals()};if(m?.type==="DSEC_WIPE"){await wipeVault();return{ok:true};}return{ok:false,reason:"unsupported_message"};})().then(reply).catch(e=>reply({ok:false,reason:String(e?.message||e)}));
 return true;
});
void ensureAlarm();
