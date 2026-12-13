// Fixture: vendored diagnostic URLs that the deployed bundle legitimately
// contains. react-dom@19.3.1 templates the error code at runtime, so the
// literal stops at the trailing slash.
var reactError = new Error(
  "Minified React error #418; visit https://react.dev/errors/ for the full message",
);
// react-router@7.18.7 configuration invariant.
function routerInvariant() {
  throw new Error(
    'Please change the parent <Route path="/a"> to <Route path="/b">. See https://reactrouter.com/en/main/routers/picking-a-router.',
  );
}
// react-router bundles @ungap/url-search-params and keeps its notice.
var ungapNotice = "https://github.com/ungap/url-search-params.";
var search = new URLSearchParams();
