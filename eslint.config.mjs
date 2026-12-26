// ESLint for the plugin's pages and dashboard widget:
//   npx eslint@10.17.0 --max-warnings 0 . $(git ls-files '*.volt')
//
// The pages are named because ESLint passes over a file that no entry below matches, without a
// word, unless it was asked for by name.
//
// The rules are listed here and nothing is imported, so npx needs no node_modules in the repo.

// A page (.volt) is a template with its script inside. The script is linted as it stands: a
// translation, "{{ lang._('text') }}", is a string to JavaScript too. The blank lines before it
// keep the line numbers of the page.
const pageScript = {
    preprocess(text) {
        const start = text.indexOf('<script>') + '<script>'.length;
        const end = text.indexOf('</script>');
        if (start < '<script>'.length || end < start) {
            throw new Error('no <script> in the page');
        }
        if (text.includes('<script', end)) {
            throw new Error('a second <script> in the page: only the first would be linted');
        }
        const linesBefore = text.slice(0, start).replace(/[^\n]/g, '');
        return [{ text: linesBefore + text.slice(start, end), filename: 'script.js' }];
    },
    postprocess(messages) {
        return messages.flat();
    },
};

const rules = {
    'curly': 'error',
    'eqeqeq': 'error',
    'no-const-assign': 'error',
    'no-dupe-keys': 'error',
    'no-dupe-else-if': 'error',
    'no-fallthrough': 'error',
    'no-redeclare': 'error',
    'no-shadow': 'error',
    'no-undef': 'error',
    'no-unreachable': 'error',
    'no-unused-vars': 'error',
    'no-use-before-define': ['error', { functions: false }],
    'no-var': 'error',
    'prefer-const': 'error',
    'valid-typeof': 'error',
};

// What OPNsense's own scripts give every page (www/js/opnsense*.js, jQuery, BootstrapDialog).
const pageGlobals = Object.fromEntries([
    '$', 'BootstrapDialog', 'ajaxCall', 'ajaxGet', 'document', 'setInterval', 'setTimeout',
    'stdDialogConfirm', 'updateServiceControlUI',
].map((name) => [name, 'readonly']));

export default [
    { linterOptions: { reportUnusedDisableDirectives: 'error' }, rules },
    { files: ['**/*.volt'], plugins: { page: { processors: { script: pageScript } } }, processor: 'page/script' },
    {
        files: ['**/*.volt/*.js'],
        languageOptions: { sourceType: 'script', globals: pageGlobals },
    },
    {
        files: ['net/*/src/opnsense/www/js/widgets/*.js'],
        languageOptions: { sourceType: 'module', globals: { $: 'readonly', BaseTableWidget: 'readonly' } },
    },
];
