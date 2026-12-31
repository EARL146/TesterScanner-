// Standalone pages use the same holiday dates as the app in Manila.
const manila = new Date(Date.now() + 8 * 60 * 60 * 1000);
const december = manila.getUTCMonth() === 11;
const day = manila.getUTCDate();
const newYear = (december && day === 31) || (manila.getUTCMonth() === 0 && day <= 7);
document.documentElement.classList.toggle('is-christmas', december && !newYear);
document.documentElement.classList.toggle('is-new-year', newYear);
