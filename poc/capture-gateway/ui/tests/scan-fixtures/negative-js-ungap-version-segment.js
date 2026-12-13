// Fixture: a @ungap/url-search-params notice with a path after the package
// name. The owning fingerprint is present, but only a sentence period may
// follow the prefix; `/v2` must be rejected as an unexpected remainder.
var ungapNotice = "https://github.com/ungap/url-search-params/v2";
var search = new URLSearchParams();
