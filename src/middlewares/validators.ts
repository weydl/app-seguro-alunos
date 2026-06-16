import { body, validationResult } from "express-validator";


export const validarRegistro = [
  body("nome")
    .trim()
    .notEmpty()
    .withMessage("Nome obrigatório")
    .escape(),

  body("email")
    .isEmail()
    .withMessage("Email inválido")
    .normalizeEmail(),

  body("senha")
    .isLength({ min: 6 })
    .withMessage("Senha deve ter no mínimo 6 caracteres")
];


export const validarLogin = [

  body("email")
    .isEmail()
    .withMessage("Email inválido")
    .normalizeEmail(),

  body("senha")
    .notEmpty()
    .withMessage("Senha obrigatória")

];


export const validarComentario = [

  body("texto")
    .trim()
    .notEmpty()
    .withMessage("Comentário vazio")
    .escape()

];


export { validationResult };