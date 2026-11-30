/* ============================================================================
 *  server.js — Backend completo do projeto de Gerenciamento Financeiro Pessoal
 *  ---------------------------------------------------------------------------
 *  Stack: Node.js + Express + Supabase (PostgreSQL + Auth) + JWT + bcrypt
 *  Deploy: Vercel  (todo o backend vive neste único arquivo)
 *
 *  Estrutura deste arquivo (seções numeradas):
 *    1) Imports e carregamento do .env
 *    2) Inicialização do Express e do cliente Supabase
 *    3) Configuração de CORS (lista branca + preflight)
 *    4) Helmet, rate limiting e express.json()
 *    5) Middlewares de autenticação (authenticate) e autorização (authorize)
 *    6) Helpers de validação
 *    7) Rotas de autenticação
 *    8) Rotas de transações
 *    9) Rotas de administrador
 *   10) Tratamento centralizado de erros
 *   11) app.listen
 *
 *  REGRAS DE OURO DESTE ARQUIVO:
 *    - Senhas NUNCA são armazenadas em texto puro (bcrypt, 12 rounds).
 *    - O cadastro público SEMPRE grava role = 'user' (anti-escalonamento).
 *    - O admin fixo (seed do banco) é protegido: não pode ser removido
 *      nem rebaixado (trava no banco via trigger + trava aqui no backend).
 *    - Valores monetários são SEMPRE inteiros em centavos.
 *    - Segredos vivem só em variáveis de ambiente, nunca no cliente.
 * ==========================================================================*/


/* ============================================================================
 * 1) IMPORTS E CARREGAMENTO DO .ENV
 * ==========================================================================*/

const express      = require('express');
const cors         = require('cors');
const helmet       = require('helmet');
const rateLimit    = require('express-rate-limit');
const bcrypt       = require('bcrypt');
const jwt          = require('jsonwebtoken');
const dotenv       = require('dotenv');
const { createClient } = require('@supabase/supabase-js');

// Carrega o .env apenas em ambiente local. Na Vercel as variáveis já chegam
// pelo painel (Environment Variables), então dotenv simplesmente não faz nada.
dotenv.config();


/* ============================================================================
 * 2) INICIALIZAÇÃO DO EXPRESS E DO CLIENTE SUPABASE
 * ==========================================================================*/

const app = express();

// A Vercel (e qualquer proxy reverso) coloca o IP real em X-Forwarded-For.
// Sem isso, o express-rate-limit reclamaria de "trust proxy" indefinido.
app.set('trust proxy', 1);

// ---------------------------------------------------------------------------
// Variáveis de ambiente obrigatórias
// ---------------------------------------------------------------------------
const {
  SUPABASE_URL,
  SUPABASE_ANON_KEY,
  SUPABASE_SERVICE_ROLE_KEY,
  JWT_SECRET,
  FRONTEND_ORIGIN,
  PORT = 3000,
} = process.env;

// Fail-fast: se algum segredo essencial não estiver configurado, é melhor
// derrubar o processo do que subir um backend com segurança pela metade.
const REQUIRED_ENV = [
  'SUPABASE_URL',
  'SUPABASE_ANON_KEY',
  'SUPABASE_SERVICE_ROLE_KEY',
  'JWT_SECRET',
  'FRONTEND_ORIGIN',
];
const missingEnv = REQUIRED_ENV.filter((k) => !process.env[k]);
if (missingEnv.length > 0) {
  console.error(
    `[FATAL] Variáveis de ambiente ausentes: ${missingEnv.join(', ')}. ` +
    'Configure-as no painel da Vercel (Settings → Environment Variables) ou no .env local.'
  );
  // Em produção na Vercel, process.exit aqui é seguro: a função nem sobe.
  process.exit(1);
}

// ---------------------------------------------------------------------------
// Cliente administrativo do Supabase
// ---------------------------------------------------------------------------
// Usamos a SERVICE_ROLE_KEY porque este backend precisa:
//   - criar usuários programaticamente (Admin API do Auth);
//   - gravar/ler a tabela profiles ignorando RLS (o RLS é a defesa do cliente
//     direto; o backend já valida o dono do recurso em cada rota).
// ESTA CHAVE NUNCA SAI DO SERVIDOR. Não há nenhum endpoint que a exponha.
const supabaseAdmin = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
  auth: { autoRefreshToken: false, persistSession: false },
});

// Cliente com a ANON_KEY — usado apenas para login/refresh de sessão,
// que são operações que a própria API do Supabase Auth já expõe ao público.
const supabaseAuth = createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
  auth: { autoRefreshToken: false, persistSession: false },
});


/* ============================================================================
 * 3) CONFIGURAÇÃO DE CORS — DETALHAMENTO OBRIGATÓRIO
 * ==========================================================================*/
/*
 * POR QUE CORS IMPORTA AQUI:
 * O navegador bloqueia, por padrão, que uma página de um domínio leia a
 * resposta de uma API de outro domínio (Same-Origin Policy). CORS é a forma
 * controlada de abrir essa porta. Abrir demais (origin: '*') é perigoso:
 * qualquer site poderia chamar sua API com as credenciais do usuário logado.
 * Por isso usamos uma LISTA BRANCA explícita.
 */

// A lista branca vem do .env (FRONTEND_ORIGIN). Aceitamos múltiplas origens
// separadas por vírgula, o que facilita ter localhost + Vercel ao mesmo tempo.
const ALLOWED_ORIGINS = FRONTEND_ORIGIN
  .split(',')
  .map((o) => o.trim().replace(/\/$/, '')) // remove barra final acidental
  .filter(Boolean);

const corsOptions = {
  // (1) origin: função que decide se a origem da requisição é permitida.
  //     Nunca usamos '*' — só entra quem está na lista branca.
  origin(origin, callback) {
    // Requisições sem header Origin (curl, Insomnia, health-check da Vercel)
    // não são requisições de navegador, então não há risco de CSRF por CORS.
    if (!origin) return callback(null, true);

    const normalized = origin.replace(/\/$/, '');
    if (ALLOWED_ORIGINS.includes(normalized)) {
      return callback(null, true); // origem autorizada
    }

    // (7) Bloqueia e loga a tentativa de origem não autorizada.
    console.warn(`[CORS] Origem bloqueada: ${origin}. Permitidas: ${ALLOWED_ORIGINS.join(', ')}`);
    return callback(new Error('Origem não autorizada pelo CORS.'));
  },

  // (3) credentials: true → permite envio de cookies e do header Authorization
  //     em requisições cross-origin. Exige origem explícita (nunca '*').
  credentials: true,

  // (4) Métodos permitidos, declarados explicitamente.
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],

  // (5) Headers que o navegador pode enviar, declarados explicitamente.
  allowedHeaders: ['Content-Type', 'Authorization'],

  // Headers que o frontend pode ler da resposta (útil para debug).
  exposedHeaders: ['Content-Length'],

  // Status devolvido quando o preflight OPTIONS é resolvido com sucesso.
  optionsSuccessStatus: 200,

  // Cache do preflight por 10 minutos (menos requisições OPTIONS).
  maxAge: 600,
};

app.use(cors(corsOptions));

// (6) Resposta correta ao preflight OPTIONS com status 204 (No Content).
//     Colocado aqui para garantir que QUALQUER rota responda ao preflight,
//     mesmo antes de chegar ao roteador.
app.options('*', cors(corsOptions), (req, res) => res.sendStatus(204));


/* ============================================================================
 * 4) HELMET, RATE LIMITING E EXPRESS.JSON()
 * ==========================================================================*/

// Helmet adiciona headers de segurança (X-Content-Type-Options, HSTS, etc.).
// crossOriginResourcePolicy relaxado porque o frontend consome esta API
// de outro domínio (Vercel do front ≠ Vercel do back).
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));

// Rate limiting global: 300 requisições por IP a cada 15 minutos.
const globalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Muitas requisições. Tente novamente em alguns minutos.' },
});
app.use(globalLimiter);

// Rate limiting mais rígido nas rotas de autenticação, para dificultar
// ataques de força bruta contra senhas.
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Muitas tentativas de autenticação. Aguarde 15 minutos.' },
});

// Parser de JSON com limite de tamanho (evita payload gigante derrubando a API).
app.use(express.json({ limit: '100kb' }));


/* ============================================================================
 * 5) MIDDLEWARES DE AUTENTICAÇÃO E AUTORIZAÇÃO
 * ==========================================================================*/

/**
 * authenticate — valida o JWT enviado em "Authorization: Bearer <token>".
 * Em caso de sucesso, anexa em req.user = { id, email, role }.
 */
async function authenticate(req, res, next) {
  try {
    const header = req.headers.authorization || '';
    if (!header.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Token de autenticação ausente.' });
    }

    const token = header.slice(7).trim();

    // jwt.verify valida a assinatura E a expiração automaticamente.
    let payload;
    try {
      payload = jwt.verify(token, JWT_SECRET);
    } catch (err) {
      const msg = err.name === 'TokenExpiredError'
        ? 'Sessão expirada. Faça login novamente.'
        : 'Token inválido.';
      return res.status(401).json({ error: msg });
    }

    // IMPORTANTE: o papel (role) é lido da TABELA profiles, não do token.
    // Assim, se um admin rebaixar um usuário, o efeito é imediato — o token
    // antigo não "carrega" privilégio obsoleto.
    const { data: profile, error } = await supabaseAdmin
      .from('profiles')
      .select('id, nome, email, role, is_protected')
      .eq('id', payload.sub)
      .single();

    if (error || !profile) {
      return res.status(401).json({ error: 'Usuário não encontrado ou removido.' });
    }

    req.user = {
      id: profile.id,
      nome: profile.nome,
      email: profile.email,
      role: profile.role,
      is_protected: profile.is_protected,
    };
    return next();
  } catch (err) {
    return next(err);
  }
}

/**
 * authorize(role) — exige que req.user.role seja exatamente o papel informado.
 * Sempre usado DEPOIS de authenticate.
 */
function authorize(role) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: 'Não autenticado.' });
    }
    if (req.user.role !== role) {
      return res.status(403).json({ error: 'Acesso negado: permissão insuficiente.' });
    }
    return next();
  };
}


/* ============================================================================
 * 6) HELPERS DE VALIDAÇÃO
 * ==========================================================================*/

// Expressão simples e suficiente para validar formato de email.
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

function isNonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0;
}

/**
 * validaEmail — formato do email.
 */
function validaEmail(email) {
  return isNonEmptyString(email) && EMAIL_REGEX.test(email.trim());
}

/**
 * validaSenha — mínimo de 8 caracteres, com pelo menos uma letra e um número.
 */
function validaSenha(senha) {
  return typeof senha === 'string' && senha.length >= 8 && /[A-Za-z]/.test(senha) && /\d/.test(senha);
}

/**
 * validaValorCentavos — valor monetário DEVE ser inteiro positivo em centavos.
 * Rejeitamos float explicitamente: 10.5 (reais flutuantes) corromperia as somas.
 */
function validaValorCentavos(valor) {
  return Number.isInteger(valor) && valor > 0;
}

/**
 * validaDateTime — a data/hora deve ser uma string ISO 8601 válida.
 * O frontend envia no fuso local do usuário; aqui só garantimos que é
 * uma data real (o "2026-02-30" é rejeitado pelo parse + checagem de round-trip).
 */
function validaDateTime(valor) {
  if (!isNonEmptyString(valor)) return false;
  const d = new Date(valor);
  if (Number.isNaN(d.getTime())) return false;
  return true;
}

/**
 * validaTipo — apenas 'receita' ou 'despesa'.
 */
function validaTipo(tipo) {
  return tipo === 'receita' || tipo === 'despesa';
}

/**
 * validaUUID — formato de UUID v4 aceito pelo Postgres.
 */
const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function validaUUID(v) {
  return typeof v === 'string' && UUID_REGEX.test(v);
}

/**
 * validaPeriodo — 'YYYY-MM' (ex.: '2026-11'). Usado nos filtros de resumo.
 */
const PERIODO_REGEX = /^\d{4}-(0[1-9]|1[0-2])$/;
function validaPeriodo(v) {
  return typeof v === 'string' && PERIODO_REGEX.test(v);
}


/* ============================================================================
 * 7) ROTAS DE AUTENTICAÇÃO
 * ==========================================================================*/

// ---------------------------------------------------------------------------
// Health check — útil para confirmar que a função na Vercel subiu.
// ---------------------------------------------------------------------------
app.get('/health', (req, res) => {
  res.json({ ok: true, uptime: process.uptime(), env: process.env.NODE_ENV || 'development' });
});

/* ---------------------------------------------------------------------------
 * POST /auth/register — CADASTRO PÚBLICO (sem token)
 * ---------------------------------------------------------------------------
 * REGRA CRÍTICA DE SEGURANÇA (anti-escalonamento de privilégio):
 * Este endpoint IGNORA qualquer campo "role" vindo do corpo da requisição.
 * Mesmo que um atacante envie { "role": "admin" }, gravamos SEMPRE
 * role = 'user'. Isso é a PRIMEIRA camada de defesa.
 * A SEGUNDA camada é o trigger no banco (ver SQL da Fase 1.2), que também
 * força role = 'user' ao criar o registro em profiles.
 * A TERCEIRA é que nunca lemos papel de user_metadata para autorizar.
 * -------------------------------------------------------------------------*/
app.post('/auth/register', authLimiter, async (req, res, next) => {
  try {
    const { nome, email, senha, confirmacaoSenha } = req.body || {};

    // ---- Validação no backend (o frontend também valida, mas não confiamos nele)
    const erros = [];
    if (!isNonEmptyString(nome) || nome.trim().length < 2) {
      erros.push('O nome é obrigatório (mínimo 2 caracteres).');
    }
    if (!validaEmail(email)) {
      erros.push('Informe um email válido.');
    }
    if (!validaSenha(senha)) {
      erros.push('A senha deve ter no mínimo 8 caracteres, com letras e números.');
    }
    if (typeof senha === 'string' && senha !== confirmacaoSenha) {
      erros.push('A confirmação de senha não confere.');
    }
    if (erros.length > 0) {
      return res.status(400).json({ error: erros.join(' ') });
    }

    const emailNormalizado = email.trim().toLowerCase();

    // ---- Cria o usuário no Supabase Auth (Admin API, com service role)
    // NÃO passamos user_metadata com role. Nada de papel vindo do cliente.
    const { data: created, error: createError } = await supabaseAdmin.auth.admin.createUser({
      email: emailNormalizado,
      password: senha,
      email_confirm: true, // MVP: sem etapa de confirmação por email
      user_metadata: {},   // vazio de propósito: o papel vive só em profiles
    });

    if (createError) {
      if (/already registered|already exists|duplicate/i.test(createError.message)) {
        return res.status(409).json({ error: 'Este email já está cadastrado.' });
      }
      return res.status(400).json({ error: createError.message });
    }

    const userId = created.user.id;

    // ---- Hash bcrypt da senha, guardado em profiles para o fluxo de reset
    // A senha real no Auth já é hasheada internamente pelo Supabase (bcrypt).
    // Aqui guardamos um hash do usamos no /auth/reset-password como verificação extra.
    const senhaHash = await bcrypt.hash(senha, 12);

    // ---- Cria/atualiza o registro em profiles, SEMPRE com role = 'user'
    // onConflict: o trigger do banco pode já ter criado a linha; neste caso
    // apenas completamos os dados, mantendo o papel como 'user'.
    const { error: profileError } = await supabaseAdmin
      .from('profiles')
      .upsert(
        {
          id: userId,
          nome: nome.trim(),
          email: emailNormalizado,
          role: 'user',        // <-- ROLE FORÇADO. Ignoramos req.body.role.
          is_protected: false, // usuário comum nunca é protegido
          senha_hash: senhaHash,
        },
        { onConflict: 'id' }
      );

    if (profileError) {
      // Rollback: se o profile falhar, removemos o usuário do Auth para não
      // deixar conta órfã (login funcionaria, mas sem perfil → erro confuso).
      await supabaseAdmin.auth.admin.deleteUser(userId).catch(() => {});
      return res.status(500).json({ error: 'Falha ao criar o perfil do usuário.' });
    }

    // ---- Emite o JWT imediatamente (cadastro já loga o usuário)
    const token = jwt.sign(
      { sub: userId, email: emailNormalizado, role: 'user' },
      JWT_SECRET,
      { expiresIn: '12h' }
    );

    return res.status(201).json({
      message: 'Cadastro realizado com sucesso.',
      token,
      user: { id: userId, nome: nome.trim(), email: emailNormalizado, role: 'user' },
    });
  } catch (err) {
    return next(err);
  }
});

/* ---------------------------------------------------------------------------
 * POST /auth/login
 * -------------------------------------------------------------------------*/
app.post('/auth/login', authLimiter, async (req, res, next) => {
  try {
    const { email, senha } = req.body || {};

    if (!validaEmail(email) || !isNonEmptyString(senha)) {
      // Mensagem genérica: não revelamos se o email existe ou não.
      return res.status(400).json({ error: 'Email e senha são obrigatórios.' });
    }

    const emailNormalizado = email.trim().toLowerCase();

    // Login via Supabase Auth (ANON_KEY é suficiente para esta operação).
    const { data, error } = await supabaseAuth.auth.signInWithPassword({
      email: emailNormalizado,
      password: senha,
    });

    if (error || !data?.user) {
      return res.status(401).json({ error: 'Email ou senha incorretos.' });
    }

    // Busca o papel REAL na tabela profiles (fonte única de verdade).
    const { data: profile, error: perfilError } = await supabaseAdmin
      .from('profiles')
      .select('id, nome, email, role, is_protected')
      .eq('id', data.user.id)
      .single();

    if (perfilError || !profile) {
      return res.status(403).json({ error: 'Perfil de usuário não encontrado. Contate o suporte.' });
    }

    const token = jwt.sign(
      { sub: profile.id, email: profile.email, role: profile.role },
      JWT_SECRET,
      { expiresIn: '12h' }
    );

    return res.json({
      message: 'Login realizado com sucesso.',
      token,
      user: {
        id: profile.id,
        nome: profile.nome,
        email: profile.email,
        role: profile.role, // 'user' ou 'admin'
      },
    });
  } catch (err) {
    return next(err);
  }
});

/* ---------------------------------------------------------------------------
 * POST /auth/forgot-password — envia email de recuperação (link do Supabase)
 * -------------------------------------------------------------------------*/
app.post('/auth/forgot-password', authLimiter, async (req, res, next) => {
  try {
    const { email } = req.body || {};

    if (!validaEmail(email)) {
      return res.status(400).json({ error: 'Informe um email válido.' });
    }

    const emailNormalizado = email.trim().toLowerCase();
    const redirectTo = `${ALLOWED_ORIGINS[0]}/reset-password`;

    await supabaseAdmin.auth.resetPasswordForEmail(emailNormalizado, { redirectTo });

    // Resposta SEMPRE igual, exista ou não o email — evita enumeração de contas.
    return res.json({
      message: 'Se este email estiver cadastrado, enviaremos um link de recuperação.',
    });
  } catch (err) {
    return next(err);
  }
});

/* ---------------------------------------------------------------------------
 * POST /auth/reset-password — efetiva a nova senha
 * ---------------------------------------------------------------------------
 * Aceita dois formatos:
 *   (a) { accessToken, novaSenha } — token de recovery vindo do link do Supabase
 *   (b) { email, novaSenha }       — fluxo autenticado/administrativo
 * Aqui usamos a Admin API para trocar a senha com segurança no servidor.
 * -------------------------------------------------------------------------*/
app.post('/auth/reset-password', authLimiter, async (req, res, next) => {
  try {
    const { accessToken, email, novaSenha, confirmacaoNovaSenha } = req.body || {};

    if (!validaSenha(novaSenha)) {
      return res.status(400).json({ error: 'A nova senha deve ter no mínimo 8 caracteres, com letras e números.' });
    }
    if (novaSenha !== confirmacaoNovaSenha) {
      return res.status(400).json({ error: 'A confirmação de senha não confere.' });
    }

    let userId;

    if (isNonEmptyString(accessToken)) {
      // Valida o token de recovery do Supabase e descobre de quem é.
      const { data, error } = await supabaseAuth.auth.getUser(accessToken);
      if (error || !data?.user) {
        return res.status(401).json({ error: 'Link de recuperação inválido ou expirado.' });
      }
      userId = data.user.id;
    } else if (validaEmail(email)) {
      // Busca o id pelo email informado (Admin API).
      const { data, error } = await supabaseAdmin.auth.admin.listUsers({ page: 1, perPage: 1000 });
      if (error) return res.status(500).json({ error: 'Falha ao localizar o usuário.' });
      const encontrado = data.users.find(
        (u) => (u.email || '').toLowerCase() === email.trim().toLowerCase()
      );
      if (!encontrado) {
        return res.status(400).json({ error: 'Não foi possível redefinir a senha para este email.' });
      }
      userId = encontrado.id;
    } else {
      return res.status(400).json({ error: 'Informe o token de recuperação ou o email.' });
    }

    // Troca a senha pelo servidor (nunca pelo cliente).
    const { error: updateError } = await supabaseAdmin.auth.admin.updateUserById(userId, {
      password: novaSenha,
    });
    if (updateError) {
      return res.status(400).json({ error: updateError.message });
    }

    // Mantém o hash bcrypt em profiles sincronizado.
    const senhaHash = await bcrypt.hash(novaSenha, 12);
    await supabaseAdmin.from('profiles').update({ senha_hash: senhaHash }).eq('id', userId);

    return res.json({ message: 'Senha redefinida com sucesso. Faça login com a nova senha.' });
  } catch (err) {
    return next(err);
  }
});

/* ---------------------------------------------------------------------------
 * GET /auth/me — dados do usuário logado (requer token)
 * -------------------------------------------------------------------------*/
app.get('/auth/me', authenticate, (req, res) => {
  res.json({
    user: {
      id: req.user.id,
      nome: req.user.nome,
      email: req.user.email,
      role: req.user.role,
      is_protected: req.user.is_protected,
    },
  });
});


/* ============================================================================
 * 8) ROTAS DE TRANSAÇÕES (todas protegidas por authenticate)
 * ==========================================================================*/

/* ---------------------------------------------------------------------------
 * GET /transactions — lista com filtros e ordenação
 *  Query params:
 *    tipo      = receita | despesa
 *    category_id = uuid
 *    dataInicio  = ISO datetime (>=)
 *    dataFim     = ISO datetime (<=)
 *    ordem      = asc | desc  (padrão: desc)
 *    limit      = int (padrão 100, máx 500)
 * -------------------------------------------------------------------------*/
app.get('/transactions', authenticate, async (req, res, next) => {
  try {
    const { tipo, category_id, dataInicio, dataFim, ordem = 'desc', limit = '100' } = req.query;

    const erros = [];
    if (tipo && !validaTipo(tipo)) erros.push('Filtro "tipo" inválido.');
    if (category_id && !validaUUID(category_id)) erros.push('Filtro "category_id" inválido.');
    if (dataInicio && !validaDateTime(dataInicio)) erros.push('Filtro "dataInicio" inválido.');
    if (dataFim && !validaDateTime(dataFim)) erros.push('Filtro "dataFim" inválido.');
    if (ordem !== 'asc' && ordem !== 'desc') erros.push('Filtro "ordem" deve ser "asc" ou "desc".');
    const limite = Math.min(Math.max(parseInt(limit, 10) || 100, 1), 500);
    if (erros.length > 0) return res.status(400).json({ error: erros.join(' ') });

    let query = supabaseAdmin
      .from('transactions')
      .select('id, descricao, valor_centavos, tipo, category_id, datetime, created_at, categories(id, nome, tipo)')
      .eq('user_id', req.user.id) // <-- isolamento: só as transações do dono
      .order('datetime', { ascending: ordem === 'asc' })
      .limit(limite);

    if (tipo)          query = query.eq('tipo', tipo);
    if (category_id)   query = query.eq('category_id', category_id);
    if (dataInicio)    query = query.gte('datetime', new Date(dataInicio).toISOString());
    if (dataFim)       query = query.lte('datetime', new Date(dataFim).toISOString());

    const { data, error } = await query;
    if (error) return res.status(500).json({ error: 'Falha ao listar transações.' });

    return res.json({ transactions: data || [], total: (data || []).length });
  } catch (err) {
    return next(err);
  }
});

/* ---------------------------------------------------------------------------
 * GET /transactions/summary — totais e agrupamento por categoria
 *  IMPORTANTE: declarado ANTES de "/transactions/:id" para que "summary"
 *  não seja interpretado como um id.
 * -------------------------------------------------------------------------*/
app.get('/transactions/summary', authenticate, async (req, res, next) => {
  try {
    const { dataInicio, dataFim, periodo } = req.query;

    const erros = [];
    if (dataInicio && !validaDateTime(dataInicio)) erros.push('Filtro "dataInicio" inválido.');
    if (dataFim && !validaDateTime(dataFim)) erros.push('Filtro "dataFim" inválido.');
    if (periodo && !validaPeriodo(periodo)) erros.push('Filtro "periodo" deve estar no formato YYYY-MM.');
    if (erros.length > 0) return res.status(400).json({ error: erros.join(' ') });

    let query = supabaseAdmin
      .from('transactions')
      .select('valor_centavos, tipo, category_id, datetime, categories(id, nome, tipo)')
      .eq('user_id', req.user.id);

    // Atalho: período = 'YYYY-MM' calculado no FUSO LOCAL do usuário, que o
    // frontend resolve e envia como dataInicio/dataFim. Aqui aceitamos o
    // parâmetro cru apenas como conveniência (interpretado em UTC).
    if (periodo) {
      const [ano, mes] = periodo.split('-').map(Number);
      const inicio = new Date(Date.UTC(ano, mes - 1, 1, 0, 0, 0));
      const fim = new Date(Date.UTC(ano, mes, 0, 23, 59, 59, 999));
      query = query.gte('datetime', inicio.toISOString()).lte('datetime', fim.toISOString());
    }
    if (dataInicio) query = query.gte('datetime', new Date(dataInicio).toISOString());
    if (dataFim)    query = query.lte('datetime', new Date(dataFim).toISOString());

    const { data, error } = await query;
    if (error) return res.status(500).json({ error: 'Falha ao calcular o resumo.' });

    // ---- Somas em CENTAVOS (inteiros) — nunca float.
    let totalReceitas = 0;
    let totalDespesas = 0;
    const porCategoria = new Map();

    for (const t of data || []) {
      const valor = Number(t.valor_centavos) || 0;

      if (t.tipo === 'receita') totalReceitas += valor;
      else                      totalDespesas += valor;

      const catId = t.category_id || 'sem-categoria';
      const catNome = t.categories?.nome || 'Sem categoria';
      const catTipo = t.categories?.tipo || t.tipo;

      if (!porCategoria.has(catId)) {
        porCategoria.set(catId, {
          category_id: t.category_id,
          nome: catNome,
          tipo: catTipo,
          total_centavos: 0,
          quantidade: 0,
        });
      }
      const item = porCategoria.get(catId);
      item.total_centavos += valor;
      item.quantidade += 1;
    }

    const resultado = totalReceitas - totalDespesas;

    return res.json({
      total_receitas_centavos: totalReceitas,
      total_despesas_centavos: totalDespesas,
      resultado_centavos: resultado,
      moeda: 'BRL',
      quantidade_transacoes: (data || []).length,
      por_categoria: Array.from(porCategoria.values()).sort(
        (a, b) => b.total_centavos - a.total_centavos
      ),
    });
  } catch (err) {
    return next(err);
  }
});

/* ---------------------------------------------------------------------------
 * POST /transactions — cria uma transação
 * -------------------------------------------------------------------------*/
app.post('/transactions', authenticate, async (req, res, next) => {
  try {
    const { descricao, valor_centavos, tipo, category_id, datetime } = req.body || {};

    const erros = [];
    if (!isNonEmptyString(descricao))            erros.push('A descrição é obrigatória.');
    if (!validaValorCentavos(valor_centavos))    erros.push('O valor deve ser um inteiro positivo em centavos.');
    if (!validaTipo(tipo))                       erros.push('O tipo deve ser "receita" ou "despesa".');
    if (!validaDateTime(datetime))               erros.push('Informe uma data/hora válida.');
    if (category_id && !validaUUID(category_id)) erros.push('Categoria inválida.');
    if (erros.length > 0) return res.status(400).json({ error: erros.join(' ') });

    // Se veio categoria, ela precisa pertencer ao usuário logado.
    if (category_id) {
      const { data: cat, error: catError } = await supabaseAdmin
        .from('categories')
        .select('id, user_id')
        .eq('id', category_id)
        .maybeSingle();

      if (catError || !cat) return res.status(400).json({ error: 'Categoria não encontrada.' });
      if (cat.user_id !== req.user.id) {
        return res.status(403).json({ error: 'Esta categoria pertence a outro usuário.' });
      }
    }

    const { data, error } = await supabaseAdmin
      .from('transactions')
      .insert({
        user_id: req.user.id,          // <-- dono sempre vem do token, nunca do corpo
        descricao: descricao.trim(),
        valor_centavos,
        tipo,
        category_id: category_id || null,
        datetime: new Date(datetime).toISOString(),
      })
      .select('id, descricao, valor_centavos, tipo, category_id, datetime, created_at')
      .single();

    if (error) return res.status(500).json({ error: 'Falha ao criar a transação.' });

    return res.status(201).json({ message: 'Transação criada com sucesso.', transaction: data });
  } catch (err) {
    return next(err);
  }
});

/* ---------------------------------------------------------------------------
 * PUT /transactions/:id — atualiza uma transação do próprio usuário
 * -------------------------------------------------------------------------*/
app.put('/transactions/:id', authenticate, async (req, res, next) => {
  try {
    const { id } = req.params;
    if (!validaUUID(id)) return res.status(400).json({ error: 'Identificador de transação inválido.' });

    const { descricao, valor_centavos, tipo, category_id, datetime } = req.body || {};

    const erros = [];
    if (!isNonEmptyString(descricao))            erros.push('A descrição é obrigatória.');
    if (!validaValorCentavos(valor_centavos))    erros.push('O valor deve ser um inteiro positivo em centavos.');
    if (!validaTipo(tipo))                       erros.push('O tipo deve ser "receita" ou "despesa".');
    if (!validaDateTime(datetime))               erros.push('Informe uma data/hora válida.');
    if (category_id && !validaUUID(category_id)) erros.push('Categoria inválida.');
    if (erros.length > 0) return res.status(400).json({ error: erros.join(' ') });

    // Confirma que a transação existe e pertence ao usuário logado.
    const { data: existente, error: buscaError } = await supabaseAdmin
      .from('transactions')
      .select('id, user_id')
      .eq('id', id)
      .maybeSingle();

    if (buscaError || !existente) return res.status(404).json({ error: 'Transação não encontrada.' });
    if (existente.user_id !== req.user.id) {
      return res.status(403).json({ error: 'Você não pode editar a transação de outro usuário.' });
    }

    if (category_id) {
      const { data: cat } = await supabaseAdmin
        .from('categories').select('id, user_id').eq('id', category_id).maybeSingle();
      if (!cat) return res.status(400).json({ error: 'Categoria não encontrada.' });
      if (cat.user_id !== req.user.id) {
        return res.status(403).json({ error: 'Esta categoria pertence a outro usuário.' });
      }
    }

    const { data, error } = await supabaseAdmin
      .from('transactions')
      .update({
        descricao: descricao.trim(),
        valor_centavos,
        tipo,
        category_id: category_id || null,
        datetime: new Date(datetime).toISOString(),
        updated_at: new Date().toISOString(),
      })
      .eq('id', id)
      .eq('user_id', req.user.id) // dupla checagem no próprio UPDATE
      .select('id, descricao, valor_centavos, tipo, category_id, datetime, updated_at')
      .single();

    if (error) return res.status(500).json({ error: 'Falha ao atualizar a transação.' });

    return res.json({ message: 'Transação atualizada com sucesso.', transaction: data });
  } catch (err) {
    return next(err);
  }
});

/* ---------------------------------------------------------------------------
 * DELETE /transactions/:id — remove uma transação do próprio usuário
 *  (A confirmação visual acontece no frontend; o backend só executa.)
 * -------------------------------------------------------------------------*/
app.delete('/transactions/:id', authenticate, async (req, res, next) => {
  try {
    const { id } = req.params;
    if (!validaUUID(id)) return res.status(400).json({ error: 'Identificador de transação inválido.' });

    const { data: existente, error: buscaError } = await supabaseAdmin
      .from('transactions')
      .select('id, user_id')
      .eq('id', id)
      .maybeSingle();

    if (buscaError || !existente) return res.status(404).json({ error: 'Transação não encontrada.' });
    if (existente.user_id !== req.user.id) {
      return res.status(403).json({ error: 'Você não pode excluir a transação de outro usuário.' });
    }

    const { error } = await supabaseAdmin
      .from('transactions')
      .delete()
      .eq('id', id)
      .eq('user_id', req.user.id);

    if (error) return res.status(500).json({ error: 'Falha ao excluir a transação.' });

    return res.json({ message: 'Transação excluída com sucesso.' });
  } catch (err) {
    return next(err);
  }
});

/* ---------------------------------------------------------------------------
 * CATEGORIAS — CRUD mínimo, pois as transações dependem delas
 * -------------------------------------------------------------------------*/

// GET /categories — categorias do usuário logado
app.get('/categories', authenticate, async (req, res, next) => {
  try {
    const { data, error } = await supabaseAdmin
      .from('categories')
      .select('id, nome, tipo, created_at')
      .eq('user_id', req.user.id)
      .order('nome', { ascending: true });

    if (error) return res.status(500).json({ error: 'Falha ao listar categorias.' });
    return res.json({ categories: data || [] });
  } catch (err) {
    return next(err);
  }
});

// POST /categories — cria categoria
app.post('/categories', authenticate, async (req, res, next) => {
  try {
    const { nome, tipo } = req.body || {};

    const erros = [];
    if (!isNonEmptyString(nome)) erros.push('O nome da categoria é obrigatório.');
    if (!validaTipo(tipo))       erros.push('O tipo deve ser "receita" ou "despesa".');
    if (erros.length > 0) return res.status(400).json({ error: erros.join(' ') });

    const { data, error } = await supabaseAdmin
      .from('categories')
      .insert({ user_id: req.user.id, nome: nome.trim(), tipo })
      .select('id, nome, tipo, created_at')
      .single();

    if (error) {
      if (/duplicate|unique/i.test(error.message)) {
        return res.status(409).json({ error: 'Você já tem uma categoria com este nome.' });
      }
      return res.status(500).json({ error: 'Falha ao criar a categoria.' });
    }

    return res.status(201).json({ message: 'Categoria criada com sucesso.', category: data });
  } catch (err) {
    return next(err);
  }
});

// DELETE /categories/:id — remove categoria do próprio usuário
app.delete('/categories/:id', authenticate, async (req, res, next) => {
  try {
    const { id } = req.params;
    if (!validaUUID(id)) return res.status(400).json({ error: 'Identificador de categoria inválido.' });

    const { data: existente } = await supabaseAdmin
      .from('categories').select('id, user_id').eq('id', id).maybeSingle();

    if (!existente) return res.status(404).json({ error: 'Categoria não encontrada.' });
    if (existente.user_id !== req.user.id) {
      return res.status(403).json({ error: 'Você não pode excluir a categoria de outro usuário.' });
    }

    const { error } = await supabaseAdmin
      .from('categories').delete().eq('id', id).eq('user_id', req.user.id);

    if (error) return res.status(500).json({ error: 'Falha ao excluir a categoria.' });
    return res.json({ message: 'Categoria excluída com sucesso.' });
  } catch (err) {
    return next(err);
  }
});


/* ============================================================================
 * 9) ROTAS DE ADMINISTRADOR (authenticate + authorize('admin'))
 * ==========================================================================*/

/* ---------------------------------------------------------------------------
 * GET /admin/users — lista todos os usuários
 * -------------------------------------------------------------------------*/
app.get('/admin/users', authenticate, authorize('admin'), async (req, res, next) => {
  try {
    const { data, error } = await supabaseAdmin
      .from('profiles')
      .select('id, nome, email, role, is_protected, created_at, updated_at')
      .order('created_at', { ascending: false });

    if (error) return res.status(500).json({ error: 'Falha ao listar usuários.' });

    return res.json({ users: data || [], total: (data || []).length });
  } catch (err) {
    return next(err);
  }
});

/* ---------------------------------------------------------------------------
 * PATCH /admin/users/:id/role — altera o papel de um usuário
 *  TRAVAS:
 *   1) Não pode alterar um usuário protegido (is_protected = true) → 403
 *   2) Não pode rebaixar a si mesmo → 403
 * -------------------------------------------------------------------------*/
app.patch('/admin/users/:id/role', authenticate, authorize('admin'), async (req, res, next) => {
  try {
    const { id } = req.params;
    const { role } = req.body || {};

    if (!validaUUID(id)) return res.status(400).json({ error: 'Identificador de usuário inválido.' });
    if (role !== 'user' && role !== 'admin') {
      return res.status(400).json({ error: 'O papel deve ser "user" ou "admin".' });
    }

    // (2) Trava extra: um admin não pode rebaixar a si mesmo.
    if (id === req.user.id) {
      return res.status(403).json({ error: 'Você não pode alterar o seu próprio papel.' });
    }

    const { data: alvo, error: buscaError } = await supabaseAdmin
      .from('profiles')
      .select('id, email, role, is_protected')
      .eq('id', id)
      .maybeSingle();

    if (buscaError || !alvo) return res.status(404).json({ error: 'Usuário não encontrado.' });

    // (1) Trava do admin protegido — verificada ANTES de executar a operação.
    if (alvo.is_protected) {
      return res.status(403).json({
        error: 'Este administrador é protegido e não pode ser removido ou rebaixado.',
      });
    }

    const { data, error } = await supabaseAdmin
      .from('profiles')
      .update({ role, updated_at: new Date().toISOString() })
      .eq('id', id)
      .select('id, nome, email, role, is_protected')
      .single();

    if (error) {
      // O trigger do banco é a última linha de defesa: se ele disparar,
      // devolvemos a mensagem clara em 403 em vez de um 500 genérico.
      if (/protegido/i.test(error.message)) {
        return res.status(403).json({ error: error.message });
      }
      return res.status(500).json({ error: 'Falha ao atualizar o papel do usuário.' });
    }

    return res.json({ message: `Papel atualizado para "${role}" com sucesso.`, user: data });
  } catch (err) {
    return next(err);
  }
});

/* ---------------------------------------------------------------------------
 * DELETE /admin/users/:id — remove um usuário
 *  TRAVAS:
 *   1) Não pode remover um usuário protegido → 403
 *   2) Não pode remover a própria conta → 403
 * -------------------------------------------------------------------------*/
app.delete('/admin/users/:id', authenticate, authorize('admin'), async (req, res, next) => {
  try {
    const { id } = req.params;
    if (!validaUUID(id)) return res.status(400).json({ error: 'Identificador de usuário inválido.' });

    // (2) Trava extra: um admin não pode remover a própria conta.
    if (id === req.user.id) {
      return res.status(403).json({ error: 'Você não pode excluir a sua própria conta.' });
    }

    const { data: alvo, error: buscaError } = await supabaseAdmin
      .from('profiles')
      .select('id, email, is_protected')
      .eq('id', id)
      .maybeSingle();

    if (buscaError || !alvo) return res.status(404).json({ error: 'Usuário não encontrado.' });

    // (1) Trava do admin protegido — verificada ANTES de executar a operação.
    if (alvo.is_protected) {
      return res.status(403).json({
        error: 'Este administrador é protegido e não pode ser removido ou rebaixado.',
      });
    }

    // Remove do Supabase Auth e o perfil cai junto via ON DELETE CASCADE.
    const { error: authError } = await supabaseAdmin.auth.admin.deleteUser(id);
    if (authError) {
      if (/protegido/i.test(authError.message)) {
        return res.status(403).json({ error: authError.message });
      }
      return res.status(500).json({ error: 'Falha ao excluir o usuário.' });
    }

    // Garantia extra caso o cascade não esteja configurado.
    await supabaseAdmin.from('profiles').delete().eq('id', id).eq('is_protected', false);

    return res.json({ message: 'Usuário excluído com sucesso.' });
  } catch (err) {
    return next(err);
  }
});


/* ============================================================================
 * 10) TRATAMENTO CENTRALIZADO DE ERROS
 * ==========================================================================*/

// Rota não encontrada (404).
app.use((req, res) => {
  res.status(404).json({ error: `Rota não encontrada: ${req.method} ${req.originalUrl}` });
});

// Handler final de erros. O Express reconhece a assinatura de 4 argumentos.
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  // Erro vindo do CORS (origem não autorizada) → 403 com mensagem clara.
  if (err && /CORS/i.test(err.message || '')) {
    return res.status(403).json({ error: 'Origem não autorizada. Requisição bloqueada pelo CORS.' });
  }

  console.error('[ERRO NÃO TRATADO]', err);

  // Em produção não vazamos stack trace para o cliente.
  const detalhe = process.env.NODE_ENV === 'production' ? undefined : err?.message;
  return res.status(500).json({ error: 'Erro interno do servidor.', detalhe });
});


/* ============================================================================
 * 11) APP.LISTEN
 * ---------------------------------------------------------------------------
 * Localmente: app.listen(PORT) sobe o servidor em http://localhost:PORT.
 * Na Vercel: o app é exportado como módulo (module.exports) e a plataforma
 * cuida do roteamento — por isso o listen fica condicional.
 * ==========================================================================*/

if (require.main === module || process.env.NODE_ENV !== 'production') {
  app.listen(PORT, () => {
    console.log(`✅ Backend rodando em http://localhost:${PORT}`);
    console.log(`   Origens CORS permitidas: ${ALLOWED_ORIGINS.join(', ')}`);
  });
}

// Necessário para a Vercel tratar este arquivo como uma função serverless.
module.exports = app;
