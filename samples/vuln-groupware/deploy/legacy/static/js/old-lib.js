/*!
 * legacy-util 1.0
 */
var LegacyUtil = (function () {
    function trim(value) {
        return value == null ? '' : String(value).replace(/^\s+|\s+$/g, '');
    }

    function pad(value, length) {
        var text = String(value);
        while (text.length < length) {
            text = '0' + text;
        }
        return text;
    }

    function toDateString(date) {
        return date.getFullYear() + '-' + pad(date.getMonth() + 1, 2) + '-' + pad(date.getDate(), 2);
    }

    return {
        trim: trim,
        pad: pad,
        toDateString: toDateString
    };
})();
