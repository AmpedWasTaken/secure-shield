const ts = require('typescript');

// Jest 29 cannot require the ESM parser used by the patched sanitizer.
// Only the parser dependency chain is opted into this transform.
module.exports = {
  process(source, filename) {
    return {
      code: ts.transpileModule(source, {
        fileName: filename,
        compilerOptions: {
          module: ts.ModuleKind.CommonJS,
          target: ts.ScriptTarget.ES2022,
          esModuleInterop: true,
          allowJs: true
        }
      }).outputText
    };
  }
};
