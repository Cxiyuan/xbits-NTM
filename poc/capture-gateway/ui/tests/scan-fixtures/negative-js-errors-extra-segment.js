// Fixture: a react.dev error URL with a path segment after the error code.
// The prefix is owned by react-dom and the code is present, but `418/extra` is
// not the documented literal (empty remainder or a bounded error code), so the
// classifier must reject it as an unexpected remainder.
var template = "Minified React error #418";
var url = "https://react.dev/errors/418/extra";
