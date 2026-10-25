/* groupware 공통 스크립트 */
(function (window) {
    'use strict';

    function formatDate(value) {
        if (!value) {
            return '';
        }
        return String(value).substring(0, 10);
    }

    function confirmSubmit(form, message) {
        if (window.confirm(message)) {
            form.submit();
        }
    }

    window.Groupware = {
        formatDate: formatDate,
        confirmSubmit: confirmSubmit
    };
})(window);
