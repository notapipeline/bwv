// ESLint for the quality-control TypeScript profile. Every rule is an error and the hook runs with
// --max-warnings 0, so nothing here is advisory. The numeric ceilings are the ones quality-control
// applies to Go, Rust and Python: raising one here makes a per-project standard.
import type { Linter } from "eslint";
import { defineConfig } from "eslint/config";
import tseslint from "typescript-eslint";

// The shared ceilings: cyclomatic complexity and lines of code per function and per file.
const cyclomaticCeiling = 15;
const functionLinesCeiling = 50;
const fileLinesCeiling = 300;
// clippy's excessive-nesting-threshold and golangci-lint's nestif.
const nestingCeiling = 4;
// clippy's too_many_arguments threshold, which the Rust profile denies.
const parametersCeiling = 7;

// bwv-oidc's own, smaller ceilings (see the last block below).
const oidcComplexityCeiling = 6;
const oidcFunctionLinesCeiling = 30;
const oidcNestingCeiling = 2;
const oidcParametersCeiling = 3;

// ESLint's recommended correctness rules. typescript-eslint's eslint-recommended block, applied
// after these, switches off the ones the compiler already proves.
const correctness = [
  "for-direction",
  "no-async-promise-executor",
  "no-case-declarations",
  "no-compare-neg-zero",
  "no-constant-binary-expression",
  "no-constant-condition",
  "no-control-regex",
  "no-debugger",
  "no-delete-var",
  "no-dupe-else-if",
  "no-duplicate-case",
  "no-empty",
  "no-empty-character-class",
  "no-empty-pattern",
  "no-empty-static-block",
  "no-ex-assign",
  "no-extra-boolean-cast",
  "no-fallthrough",
  "no-global-assign",
  "no-invalid-regexp",
  "no-irregular-whitespace",
  "no-loss-of-precision",
  "no-misleading-character-class",
  "no-nonoctal-decimal-escape",
  "no-octal",
  "no-prototype-builtins",
  "no-regex-spaces",
  "no-self-assign",
  "no-shadow-restricted-names",
  "no-sparse-arrays",
  "no-unassigned-vars",
  "no-unexpected-multiline",
  "no-unsafe-finally",
  "no-unsafe-optional-chaining",
  "no-unused-labels",
  "no-unused-private-class-members",
  "no-useless-assignment",
  "no-useless-backreference",
  "no-useless-catch",
  "no-useless-escape",
  "preserve-caught-error",
  "require-yield",
  "use-isnan",
  "valid-typeof",
];

// Hazards and readability rules beyond the presets that take no options.
const strictness = [
  "default-case-last",
  "guard-for-in",
  "no-caller",
  "no-constructor-return",
  "no-eval",
  "no-extend-native",
  "no-implicit-coercion",
  "no-iterator",
  "no-labels",
  "no-lonely-if",
  "no-multi-assign",
  "no-nested-ternary",
  "no-new-func",
  "no-new-wrappers",
  "no-promise-executor-return",
  "no-proto",
  "no-script-url",
  "no-self-compare",
  "no-template-curly-in-string",
  "no-unmodified-loop-condition",
  "no-unreachable-loop",
  "no-useless-computed-key",
  "no-useless-concat",
  "no-useless-rename",
  "no-useless-return",
  "no-var",
  "prefer-arrow-callback",
  "prefer-const",
  "prefer-object-has-own",
  "prefer-object-spread",
  "prefer-template",
  "radix",
  "symbol-description",
  "yoda",
  "@typescript-eslint/consistent-type-exports",
  "@typescript-eslint/consistent-type-imports",
  "@typescript-eslint/explicit-member-accessibility",
  "@typescript-eslint/explicit-module-boundary-types",
  "@typescript-eslint/member-ordering",
  "@typescript-eslint/method-signature-style",
  "@typescript-eslint/no-import-type-side-effects",
  "@typescript-eslint/no-loop-func",
  "@typescript-eslint/no-misused-promises",
  "@typescript-eslint/no-non-null-assertion",
  "@typescript-eslint/no-shadow",
  "@typescript-eslint/no-unnecessary-qualifier",
  "@typescript-eslint/no-unsafe-type-assertion",
  "@typescript-eslint/no-use-before-define",
  "@typescript-eslint/no-useless-empty-export",
  "@typescript-eslint/prefer-readonly",
  "@typescript-eslint/promise-function-async",
  "@typescript-eslint/require-array-sort-compare",
];

// Rules with options, each set to its strictest useful value.
const configured: Linter.RulesRecord = {
  "array-callback-return": ["error", { checkForEach: true }],
  complexity: ["error", cyclomaticCeiling],
  curly: ["error", "all"],
  eqeqeq: ["error", "always"],
  "max-depth": ["error", nestingCeiling],
  "max-lines": ["error", { max: fileLinesCeiling, skipBlankLines: true, skipComments: true }],
  "max-lines-per-function": [
    "error",
    { max: functionLinesCeiling, skipBlankLines: true, skipComments: true },
  ],
  "max-nested-callbacks": ["error", nestingCeiling],
  "max-statements-per-line": ["error", { max: 1 }],
  "no-cond-assign": ["error", "always"],
  "no-console": ["error", { allow: ["debug", "info", "warn", "error"] }],
  "no-else-return": ["error", { allowElseIf: false }],
  "no-param-reassign": ["error", { props: true }],
  "no-plusplus": ["error", { allowForLoopAfterthoughts: true }],
  "no-return-assign": ["error", "always"],
  "no-sequences": ["error", { allowInParentheses: false }],
  "no-unneeded-ternary": ["error", { defaultAssignment: false }],
  "no-warning-comments": ["error", { terms: ["todo", "fixme", "bug", "hack", "xxx"] }],
  "object-shorthand": ["error", "always"],
  "one-var": ["error", "never"],
  "operator-assignment": ["error", "always"],
  "@typescript-eslint/ban-ts-comment": [
    "error",
    {
      "ts-check": false,
      "ts-expect-error": "allow-with-description",
      "ts-ignore": true,
      "ts-nocheck": true,
    },
  ],
  "@typescript-eslint/explicit-function-return-type": [
    "error",
    { allowExpressions: false, allowHigherOrderFunctions: false, allowIIFEs: false },
  ],
  "@typescript-eslint/max-params": ["error", { max: parametersCeiling }],
  "@typescript-eslint/no-explicit-any": ["error", { fixToUnknown: false, ignoreRestArgs: false }],
  "@typescript-eslint/no-floating-promises": ["error", { ignoreIIFE: false, ignoreVoid: false }],
  "@typescript-eslint/no-magic-numbers": [
    "error",
    {
      enforceConst: true,
      ignore: [0, 1],
      ignoreEnums: true,
      ignoreNumericLiteralTypes: true,
      ignoreReadonlyClassProperties: true,
      ignoreTypeIndexes: true,
    },
  ],
  "@typescript-eslint/return-await": ["error", "always"],
  "@typescript-eslint/strict-boolean-expressions": [
    "error",
    {
      allowAny: false,
      allowNullableBoolean: false,
      allowNullableEnum: false,
      allowNullableNumber: false,
      allowNullableObject: false,
      allowNullableString: false,
      allowNumber: false,
      allowString: false,
    },
  ],
  "@typescript-eslint/switch-exhaustiveness-check": [
    "error",
    {
      allowDefaultCaseForExhaustiveSwitch: false,
      considerDefaultExhaustiveForUnions: false,
      requireDefaultForNonUnion: true,
    },
  ],
};

// Names say what a thing is: types are PascalCase, values camelCase, constants may be UPPER_CASE,
// a boolean reads as a question, and no name hides behind an underscore or an I prefix.
const naming: Linter.RulesRecord = {
  "@typescript-eslint/naming-convention": [
    "error",
    {
      selector: "default",
      format: ["camelCase"],
      leadingUnderscore: "forbid",
      trailingUnderscore: "forbid",
    },
    { selector: "import", format: ["camelCase", "PascalCase"] },
    { selector: "variable", modifiers: ["const"], format: ["camelCase", "UPPER_CASE"] },
    {
      selector: ["variable", "parameter", "accessor", "classProperty"],
      types: ["boolean"],
      format: ["PascalCase"],
      prefix: ["is", "has", "can", "should", "did", "will", "was"],
    },
    { selector: "typeLike", format: ["PascalCase"] },
    { selector: "interface", format: ["PascalCase"], custom: { regex: "^I[A-Z]", match: false } },
    { selector: "enumMember", format: ["PascalCase"] },
    {
      selector: ["objectLiteralProperty", "typeProperty"],
      modifiers: ["requiresQuotes"],
      format: null,
    },
  ],
};

const asErrors = (rules: readonly string[]): Linter.RulesRecord =>
  Object.fromEntries(rules.map((rule): [string, Linter.RuleSeverity] => [rule, "error"]));

export default defineConfig(
  { ignores: ["dist/**", "build/**"] },
  {
    files: ["**/*.ts", "**/*.tsx", "**/*.mts", "**/*.cts"],
    extends: [tseslint.configs.strictTypeChecked, tseslint.configs.stylisticTypeChecked],
    languageOptions: { parserOptions: { projectService: true } },
    linterOptions: {
      noInlineConfig: false,
      reportUnusedDisableDirectives: "error",
      reportUnusedInlineConfigs: "error",
    },
    rules: {
      ...asErrors(correctness),
      ...tseslint.configs.eslintRecommended.rules,
      ...asErrors(strictness),
      ...configured,
      ...naming,
    },
  },
  // bwv-oidc tightens the profile: smaller ceilings than the shared ones, and no inline waivers
  // or @ts-expect-error at all. Everything above is the quality-control template, unchanged.
  {
    linterOptions: { noInlineConfig: true },
    rules: {
      complexity: ["error", oidcComplexityCeiling],
      "max-depth": ["error", oidcNestingCeiling],
      "max-lines-per-function": [
        "error",
        { max: oidcFunctionLinesCeiling, skipBlankLines: true, skipComments: true },
      ],
      "max-nested-callbacks": ["error", oidcNestingCeiling],
      "@typescript-eslint/ban-ts-comment": [
        "error",
        { "ts-check": false, "ts-expect-error": true, "ts-ignore": true, "ts-nocheck": true },
      ],
      "@typescript-eslint/max-params": ["error", { max: oidcParametersCeiling }],
    },
  },
);
