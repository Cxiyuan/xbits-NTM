// Fixture: the three vendor diagnostic URLs the deployed bundle really
// contains, written verbatim. The classifier must accept each one only inside
// a chunk that carries the owning dependency's fingerprint, and the remainder
// after the documented prefix must match the package's own literal:
//
//   react.dev error template        -> empty remainder (code concatenated later)
//   react-router config invariant   -> 'routers/picking-a-router.'
//   @ungap/url-search-params notice -> '.' (the sentence period only)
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
