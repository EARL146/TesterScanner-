// The standalone documents don't load the app. Use the same December window in Manila.
if (new Date(Date.now() + 8 * 60 * 60 * 1000).getUTCMonth() === 11) {
  document.documentElement.classList.add('is-christmas');
}
