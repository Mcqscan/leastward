// TypeDoc's options for the API reference of the TypeScript packages, one
// Markdown page per entry point of a package (typedoc-plugin-markdown);
// scripts/prepare_docs.py runs it once per package, with the package's
// tsconfig, entry points and name.

import { OptionDefaults } from "typedoc";

export default {
  plugin: ["typedoc-plugin-markdown"],
  // a JSON Schema keyword in the comments of the generated policy types
  blockTags: [...OptionDefaults.blockTags, "@minItems"],
  readme: "none",
  excludePrivate: true,
  // the members a class inherits from Error
  excludeExternals: true,
  disableSources: true,
  outputFileStrategy: "modules",
  entryModule: "index",
  entryFileName: "index.md",
  hidePageHeader: true,
  hideBreadcrumbs: true,
  useCodeBlocks: true,
  parametersFormat: "table",
  interfacePropertiesFormat: "table",
  classPropertiesFormat: "table",
  propertyMembersFormat: "table",
  typeDeclarationFormat: "table",
  enumMembersFormat: "table",
};
