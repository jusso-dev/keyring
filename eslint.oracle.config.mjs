import oracles from '@tanstack/eslint-plugin-oracles'
import tsParser from '@typescript-eslint/parser'

export default [
  {
    files: ['tests/oracles/**/*.ts'],
    languageOptions: { parser: tsParser },
  },
  oracles.configs.recommended,
  oracles.configs.production,
  {
    files: ['static/**/*.js'],
    plugins: { oracle: oracles },
    rules: { 'oracle/probe-form': 'error' },
  },
]
