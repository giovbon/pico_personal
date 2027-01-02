// Package testdata shares synthetic Portuguese fixtures across the model
// and SQLite retrieval tests. Each query targets the corresponding note.
package testdata

// Each query targets the corresponding example memory. Use synthetic facts
// so this experiment is reproducible without reading a personal database.
var Words = [][2]string{
	{"carro", "Seguro do automóvel"},
	{"cachorro", "Passeio com meu cão"},
	{"ensino", "Matrícula na escola"},
	{"emprego", "Novo contrato de trabalho"},
	{"esporte", "Treino de futebol"},
	{"mar", "Férias na praia"},
	{"médico", "Consulta no hospital"},
	{"leitura", "Lista de livros"},
	{"comida", "Receita para o jantar"},
	{"viagem", "Reserva no hotel"},
	{"computador", "Manutenção do sistema"},
	{"dinheiro", "Conta no banco"},
	{"música", "Aula de piano"},
	{"filme", "Ingresso de cinema"},
	{"chuva", "Previsão do tempo"},
	{"avião", "Chegada ao aeroporto"},
}

var Questions = [][2]string{
	{"Quando vence o seguro do meu carro?", "A apólice do automóvel vence em junho."},
	{"Qual é o nome do meu cachorro?", "Meu cão se chama Bento."},
	{"Onde vou estudar inglês?", "Curso de inglês na escola do centro."},
	{"Qual é meu horário de trabalho?", "Meu expediente começa às nove horas."},
	{"Quando é o treino de futebol?", "Jogo bola toda quarta à noite."},
	{"Em qual praia passei as férias?", "Nas últimas férias fui à praia de Pipa."},
	{"Onde tenho consulta médica?", "Consulta no hospital municipal às 14h."},
	{"Que livro estou lendo?", "Minha leitura atual é Dom Casmurro."},
	{"O que vamos cozinhar hoje?", "O jantar de hoje vai ser sopa de legumes."},
	{"Qual é o hotel da viagem?", "Reservei o Hotel Central para a viagem de abril."},
	{"Onde consertaram o meu computador?", "Levei o notebook para manutenção na loja da esquina."},
	{"Em qual banco tenho conta?", "Minha conta corrente é no Banco do Brasil."},
	{"Quando é minha aula de música?", "Tenho aulas de piano às sextas."},
	{"Qual filme vamos assistir?", "Comprei ingressos de cinema para ver um documentário."},
	{"Será que chove amanhã?", "A previsão do tempo para amanhã é de chuva."},
	{"Que horas sai meu voo?", "O avião decola às sete da manhã."},
}
