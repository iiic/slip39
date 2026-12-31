# Use

Compile third party libraries for use in the browser.

```
$ npm install
$ npm run build
```

This will create a file /path/to/slip39/src/js/slip39-libs.js

# Changes in slip39-js

`npm install` applies patches/slip39+0.1.9.patch to the published slip39-js. The
patch lets the caller of `fromArray()` set the random values used to split the
secret, ignores extra spaces between the words of a share, and exports
`decodeMnemonic()` and `interpolate()` from the helper.
