import type { FastifyInstance, FastifySchemaCompiler, FastifySerializerCompiler } from "fastify";
import {
  Ajv2020,
  type AnySchema,
  type ErrorObject,
  type Options as AjvOptions,
} from "ajv/dist/2020.js";
import * as ajvFormatsModule from "ajv-formats";
import type { FormatsPlugin } from "ajv-formats";

export type JsonSchema = Exclude<AnySchema, boolean>;

export interface JsonSchema202012Options {
  readonly schemas?: readonly JsonSchema[];
  readonly ajv?: AjvOptions;
  readonly annotationKeywords?: readonly string[];
}

export interface JsonSchema202012Runtime {
  readonly ajv: Ajv2020;
}

export class ResponseSchemaValidationError extends Error {
  readonly code = "RESPONSE_SCHEMA_INVALID";
  readonly statusCode = 500;
  readonly validation: readonly ErrorObject[];

  constructor(errors: readonly ErrorObject[] | null | undefined) {
    super("The response does not match its declared JSON Schema");
    this.name = "ResponseSchemaValidationError";
    this.validation = errors ?? [];
  }
}

const defaultAnnotationKeywords: readonly string[] = [];

// ajv-formats is CommonJS and its TypeScript declaration exposes a default
// export. Node presents that callable as the namespace default at runtime.
const addFormats = ajvFormatsModule.default as unknown as FormatsPlugin;

/**
 * Installs one Draft 2020-12 Ajv instance as Fastify's request validator and,
 * deliberately, a plain JSON.stringify response serializer. Fastify's default
 * fast-json-stringify compiler accepts Draft 7 schemas, so it cannot be used
 * with this schema dialect without translating schemas.
 */
export function installJsonSchema202012(
  fastify: FastifyInstance,
  options: JsonSchema202012Options = {},
): JsonSchema202012Runtime {
  const ajv = new Ajv2020({
    allErrors: true,
    coerceTypes: false,
    removeAdditional: false,
    useDefaults: false,
    strict: true,
    validateFormats: true,
    ...options.ajv,
  });

  addFormats(ajv);

  for (const keyword of options.annotationKeywords ?? defaultAnnotationKeywords) {
    ajv.addKeyword({ keyword, valid: true });
  }

  for (const schema of options.schemas ?? []) {
    ajv.addSchema(schema);
    fastify.addSchema(schema);
  }

  const validatorCompiler: FastifySchemaCompiler<AnySchema> = ({ schema }) =>
    ajv.compile(schema);

  const serializerCompiler: FastifySerializerCompiler<AnySchema> = ({ schema }) => {
    const validate = ajv.compile(schema);

    return (data: unknown): string => {
      if (!validate(data)) {
        throw new ResponseSchemaValidationError(validate.errors);
      }

      const serialized = JSON.stringify(data);
      if (serialized === undefined) {
        throw new ResponseSchemaValidationError([]);
      }

      return serialized;
    };
  };

  fastify.setValidatorCompiler(validatorCompiler);
  fastify.setSerializerCompiler(serializerCompiler);

  return { ajv };
}
