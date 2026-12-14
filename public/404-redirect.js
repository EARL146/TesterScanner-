(function redirectStaticRoute() {
  var location = window.location;
  var route = location.pathname.replace(/\\+/g, '/').replace(/^\/+/, '/').replace(/\/+$/, '') || '/';
  var extra = location.search ? '&' + location.search.slice(1) : '';
  location.replace(location.protocol + '//' + location.host + '/?p=' + encodeURIComponent(route) + extra + location.hash);
})();
