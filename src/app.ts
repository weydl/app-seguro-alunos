import express, { Request, Response } from "express";
import session from "express-session";
import { readFileSync, writeFileSync } from "fs";

import bcrypt from "bcrypt";

import helmet from "helmet";
import cors from "cors";

import { limiterGeral, limiterLogin } from "./middlewares/rateLimiter";

import {
  validarRegistro,
  validarLogin,
  validarComentario,
  validationResult,
} from "./middlewares/validators";

const app = express();

// PROTEÇÕES

app.use(helmet());

app.use(cors());

app.use(limiterGeral);

// PARSERS

app.use(express.json());

app.use(express.urlencoded({ extended: true }));

// SESSION

app.use(
  session({
    secret: "MeuSegredoMuitoGrande123!@#2025",

    resave: false,

    saveUninitialized: false,

    cookie: {
      maxAge: 60 * 60 * 1000,
      httpOnly: true,
      secure: false,
    },
  })
);

app.set("view engine", "ejs");

app.set("views", "./src/views");

app.use(express.static("public"));

// FUNÇÕES JSON

function carregarUsers() {
  try {
    return JSON.parse(readFileSync("dados/usuarios.json", "utf-8"));
  } catch {
    return [];
  }
}

function salvarUsers(u: any[]) {
  writeFileSync("dados/usuarios.json", JSON.stringify(u, null, 2));
}

function carregarComentarios() {
  try {
    return JSON.parse(readFileSync("dados/comentarios.json", "utf-8"));
  } catch {
    return [];
  }
}

function salvarComentarios(c: any[]) {
  writeFileSync("dados/comentarios.json", JSON.stringify(c, null, 2));
}

// LOGIN

app.post(
  "/login",

  limiterLogin,

  validarLogin,

  async (req: Request, res: Response) => {
    const erros = validationResult(req);

    if (!erros.isEmpty()) {
      req.session.flash = "Email ou senha incorretos.";

      return res.redirect("/login");
    }

    const { email, senha } = req.body;

    const users = carregarUsers();

    const user = users.find((u: any) => u.email === email);

    if (!user) {
      req.session.flash = "Email ou senha incorretos.";

      return res.redirect("/login");
    }

    const senhaValida = await bcrypt.compare(senha, user.senha);

    if (!senhaValida) {
      req.session.flash = "Email ou senha incorretos.";

      return res.redirect("/login");
    }

    req.session.userId = user.id;

    req.session.userName = user.nome;

    req.session.userRole = user.role;

    res.redirect("/");
  }
);

// TELA LOGIN

app.get(
  "/login",

  (req: Request, res: Response) => {
    const flash = req.session.flash || null;

    req.session.flash = null;

    res.render("login", { flash });
  }
);

// TELA REGISTRO

app.get(
  "/registro",

  (req: Request, res: Response) => {
    const flash = req.session.flash || null;

    req.session.flash = null;

    res.render("registro", { flash });
  }
);

// REGISTRO

app.post(
  "/registro",

  validarRegistro,

  async (req: Request, res: Response) => {
    const erros = validationResult(req);

    if (!erros.isEmpty()) {
      req.session.flash = erros.array()[0].msg;

      return res.redirect("/registro");
    }

    const { nome, email, senha } = req.body;

    const users = carregarUsers();

    const existe = users.find((u: any) => u.email === email);

    if (existe) {
      req.session.flash = "Email já cadastrado";

      return res.redirect("/registro");
    }

    const senhaHash = await bcrypt.hash(senha, 10);

    users.push({
      id: users.length + 1,

      nome,

      email,

      senha: senhaHash,

      role: "user",
    });

    salvarUsers(users);

    req.session.flash = "Conta criada!";

    res.redirect("/login");
  }
);

// LOGOUT

app.get(
  "/logout",

  (req: Request, res: Response) => {
    req.session.destroy(() => {
      res.redirect("/login");
    });
  }
);

// HOME

app.get(
  "/",

  (req: Request, res: Response) => {
    if (!req.session.userId) {
      return res.redirect("/login");
    }

    const comentarios = carregarComentarios();

    const flash = req.session.flash || null;

    req.session.flash = null;

    res.render(
      "home",

      {
        nome: req.session.userName,

        role: req.session.userRole,

        comentarios,

        flash,
      }
    );
  }
);

// COMENTÁRIO

app.post(
  "/comentar",

  validarComentario,

  (req: Request, res: Response) => {
    if (!req.session.userId) {
      return res.redirect("/login");
    }

    const erros = validationResult(req);

    if (!erros.isEmpty()) {
      req.session.flash = erros.array()[0].msg;

      return res.redirect("/");
    }

    const comentarios = carregarComentarios();

    comentarios.push({
      id: comentarios.length + 1,

      userId: req.session.userId,

      autor: req.session.userName,

      texto: req.body.texto,

      data: new Date().toLocaleDateString("pt-BR"),
    });

    salvarComentarios(comentarios);

    res.redirect("/");
  }
);

// EDITAR

app.post(
  "/comentarios/:id/editar",

  (req: Request, res: Response) => {
    if (!req.session.userId) {
      return res.redirect("/login");
    }

    const comentarios = carregarComentarios();

    const c = comentarios.find((c: any) => c.id === Number(req.params.id));

    if (!c || c.userId !== req.session.userId) {
      return res.redirect("/");
    }

    c.texto = req.body.texto;

    salvarComentarios(comentarios);

    res.redirect("/");
  }
);

// REMOVER

app.post(
  "/comentarios/:id/remover",

  (req: Request, res: Response) => {
    if (!req.session.userId) {
      return res.redirect("/login");
    }

    let comentarios = carregarComentarios();

    const comentario = comentarios.find(
      (c: any) => c.id === Number(req.params.id)
    );

    if (!comentario || comentario.userId !== req.session.userId) {
      return res.redirect("/");
    }

    comentarios = comentarios.filter(
      (c: any) => c.id !== Number(req.params.id)
    );

    salvarComentarios(comentarios);

    res.redirect("/");
  }
);

// API SEM SENHA

app.get(
  "/api/usuarios",

  (req: Request, res: Response) => {
    const users = carregarUsers();

    const semSenha = users.map(({ senha, ...rest }: any) => rest);

    res.json(semSenha);
  }
);

// ADMIN

app.get(
  "/admin",

  (req: Request, res: Response) => {
    if (!req.session.userId) {
      return res.redirect("/login");
    }

    if (req.session.userRole !== "admin") {
      return res.redirect("/");
    }

    res.render(
      "admin",

      {
        usuarios: carregarUsers(),

        flash: null,
      }
    );
  }
);

app.listen(3000, () => {
  console.log("Servidor rodando em http://localhost:3000");
});
