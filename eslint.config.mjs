import js from '@eslint/js';
import css from '@eslint/css';
import globals from 'globals';

export default [
  {
    files: ['internal/app/web/static/**/*.js'],
    ...js.configs.recommended,
    languageOptions: {globals: {...globals.browser, ...globals.serviceworker, __PRECACHE_ASSETS__: 'readonly'}},
  },
  {
    files: ['internal/app/web/static/**/*.css'], plugins: {css}, language: 'css/css',
    rules: {
      ...css.configs.recommended.rules,
      'css/no-invalid-properties': ['error', {allowUnknownVariables: true}], // Theme tokens span stylesheets.
      'css/use-baseline': 'off', // Existing styles provide fallbacks for progressive enhancements.
    },
  },
];
