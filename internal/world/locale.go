package world

import "strings"

// locale is the vocabulary for people of one country.
type locale struct {
	country, dial, currency  string
	join                     string // between the parts of a double surname
	first, last, city, mails []string
}

func list(s string) []string { return strings.Split(s, ",") }

var locales = [...]locale{
	{"DE", "+49", "EUR", "-",
		list("Anna,Lukas,Sabine,Jonas,Katharina,Stefan,Miriam,Felix,Petra,Tobias,Lena,Matthias,Claudia,Nico,Franziska,Uwe,Jana,Holger,Marlene,Dennis"),
		list("Müller,Schmidt,Schneider,Fischer,Weber,Meyer,Wagner,Becker,Schulz,Hoffmann,Koch,Bauer,Richter,Klein,Wolf,Schröder,Neumann,Schwarz,Zimmermann,Braun,Krüger,Hofmann,Hartmann,Lange,Schmitt,Werner,Krause,Meier,Lehmann,Schmid,Schulze,Maier,Köhler,Herrmann,König,Walter,Mayer,Huber,Kaiser,Fuchs"),
		list("Hamburg,Leipzig,Köln,Stuttgart,Bremen,Nürnberg"),
		list("gmx.de,web.de,t-online.de,gmail.com")},
	{"FR", "+33", "EUR", "-",
		list("Camille,Julien,Nathalie,Thomas,Élodie,Nicolas,Sophie,Antoine,Chloé,Laurent,Manon,Pierre,Isabelle,Maxime,Aurélie,Benoît,Léa,Christophe,Margaux,Hugo"),
		list("Martin,Bernard,Dubois,Thomas,Robert,Richard,Petit,Durand,Leroy,Moreau,Simon,Laurent,Lefebvre,Michel,Garcia,David,Bertrand,Roux,Vincent,Fournier,Morel,Girard,André,Lefèvre,Mercier,Dupont,Lambert,Bonnet,François,Martinez,Legrand,Garnier,Faure,Rousseau,Blanc,Guérin,Muller,Henry,Roussel,Nicolas"),
		list("Lyon,Nantes,Toulouse,Lille,Rennes,Grenoble"),
		list("orange.fr,free.fr,laposte.net,gmail.com")},
	{"ES", "+34", "EUR", " ",
		list("Lucía,Javier,Carmen,Pablo,Marta,Alejandro,Elena,Sergio,Cristina,Diego,Laura,Rubén,Nuria,Álvaro,Inés,Miguel,Patricia,Iván,Rocío,Jorge"),
		list("García,Rodríguez,González,Fernández,López,Martínez,Sánchez,Pérez,Gómez,Martín,Jiménez,Ruiz,Hernández,Díaz,Moreno,Muñoz,Álvarez,Romero,Alonso,Gutiérrez,Navarro,Torres,Domínguez,Vázquez,Ramos,Gil,Ramírez,Serrano,Blanco,Molina,Morales,Suárez,Ortega,Delgado,Castro,Ortiz,Rubio,Marín,Sanz,Iglesias"),
		list("Valencia,Sevilla,Zaragoza,Málaga,Bilbao,Murcia"),
		list("hotmail.es,yahoo.es,telefonica.net,gmail.com")},
	{"IT", "+39", "EUR", " ",
		list("Giulia,Marco,Francesca,Alessandro,Chiara,Luca,Valentina,Matteo,Sara,Davide,Martina,Andrea,Elisa,Simone,Federica,Stefano,Paola,Riccardo,Ilaria,Giorgio"),
		list("Rossi,Russo,Ferrari,Esposito,Bianchi,Romano,Colombo,Ricci,Marino,Greco,Bruno,Gallo,Conti,De Luca,Mancini,Costa,Giordano,Rizzo,Lombardi,Moretti,Barbieri,Fontana,Santoro,Mariani,Rinaldi,Caruso,Ferrara,Galli,Martini,Leone,Longo,Gentile,Martinelli,Vitale,Lombardo,Serra,Coppola,De Santis,Marchetti,Parisi"),
		list("Torino,Bologna,Firenze,Genova,Verona,Bari"),
		list("libero.it,virgilio.it,tiscali.it,gmail.com")},
	{"NL", "+31", "EUR", "-",
		list("Sanne,Daan,Femke,Bram,Lotte,Jeroen,Anouk,Thijs,Marieke,Ruben,Eline,Sander,Iris,Joost,Fleur,Maarten,Esther,Niels,Willemijn,Koen"),
		list("de Jong,Jansen,de Vries,van den Berg,Bakker,van Dijk,Visser,Janssen,Smit,Meijer,de Boer,Mulder,de Groot,Bos,Vos,Peters,Hendriks,van Leeuwen,Dekker,Brouwer,de Wit,Dijkstra,Smits,de Graaf,van der Meer,Kok,Jacobs,van der Linden,Vermeulen,de Haan,van den Broek,de Bruijn,van der Heijden,Schouten,van Beek,Willems,van Vliet,Hoekstra,Maas,Verhoeven"),
		list("Utrecht,Eindhoven,Rotterdam,Groningen,Haarlem,Arnhem"),
		list("ziggo.nl,kpnmail.nl,hetnet.nl,gmail.com")},
	{"PL", "+48", "PLN", "-",
		list("Agnieszka,Piotr,Magdalena,Tomasz,Katarzyna,Paweł,Joanna,Marcin,Monika,Łukasz,Aleksandra,Michał,Natalia,Grzegorz,Karolina,Jakub,Ewa,Rafał,Zuzanna,Wojciech"),
		list("Nowak,Wójcik,Kowalczyk,Woźniak,Mazur,Krawczyk,Kaczmarek,Zając,Król,Wróbel,Stępień,Adamczyk,Dudek,Pawlak,Walczak,Sikora,Baran,Szewczyk,Pietrzak,Marciniak,Bąk,Duda,Włodarczyk,Kubiak,Kaźmierczak,Sobczak,Kołodziej,Czajka,Gajda,Mróz,Urban,Wilk,Tomczak,Lis,Mazurek,Kania,Bednarek,Zięba,Szulc,Madej"),
		list("Kraków,Wrocław,Poznań,Gdańsk,Łódź,Katowice"),
		list("wp.pl,onet.pl,o2.pl,gmail.com")},
	{"GB", "+44", "GBP", "-",
		list("Emily,James,Charlotte,Oliver,Rebecca,Daniel,Hannah,Matthew,Lucy,Callum,Sophie,Adam,Megan,Ryan,Gemma,Stuart,Abigail,Kieran,Natalie,Graham"),
		list("Smith,Jones,Taylor,Brown,Williams,Wilson,Johnson,Davies,Patel,Robinson,Wright,Thompson,Evans,Walker,White,Roberts,Green,Hall,Wood,Jackson,Clarke,Khan,Harris,Lewis,Cooper,Ward,Turner,Hill,Moore,Baker,Morris,Shaw,Ellis,Murphy,Marshall,Hughes,Fraser,Begum,Griffiths,Barnes"),
		list("Leeds,Bristol,Manchester,Sheffield,Cardiff,Edinburgh"),
		list("btinternet.com,sky.com,hotmail.co.uk,gmail.com")},
	{"SE", "+46", "SEK", "-",
		list("Elin,Erik,Sofia,Johan,Emma,Anders,Linnea,Oskar,Karin,Fredrik,Ida,Gustav,Malin,Henrik,Åsa,Mattias,Ebba,Viktor,Ulrika,Axel"),
		list("Andersson,Johansson,Karlsson,Nilsson,Eriksson,Larsson,Olsson,Persson,Svensson,Gustafsson,Pettersson,Jonsson,Jansson,Hansson,Bengtsson,Jönsson,Lindberg,Jakobsson,Magnusson,Olofsson,Lindström,Lindqvist,Lindgren,Axelsson,Berg,Bergström,Lundberg,Lind,Lundgren,Lundqvist,Mattsson,Berglund,Fredriksson,Sandberg,Henriksson,Forsberg,Sjöberg,Wallin,Engström,Danielsson"),
		list("Göteborg,Malmö,Uppsala,Västerås,Örebro,Linköping"),
		list("telia.com,hotmail.se,bredband.net,gmail.com")},
	{"TR", "+90", "TRY", " ",
		list("Ayşe,Mehmet,Elif,Mustafa,Zeynep,Emre,Merve,Burak,Selin,Ahmet,Esra,Kerem,Büşra,Murat,Derya,Onur,Gizem,Serkan,Ceren,Hakan"),
		list("Yılmaz,Kaya,Demir,Çelik,Şahin,Yıldız,Yıldırım,Öztürk,Aydın,Özdemir,Arslan,Doğan,Kılıç,Aslan,Çetin,Kara,Koç,Kurt,Özkan,Şimşek,Polat,Korkmaz,Özcan,Çakır,Erdoğan,Can,Acar,Şen,Aktaş,Güler,Yalçın,Güneş,Bozkurt,Bulut,Keskin,Ünal,Turan,Gül,Özer,Tekin"),
		list("İzmir,Ankara,Bursa,Antalya,Konya,Eskişehir"),
		list("hotmail.com,outlook.com,yandex.com,gmail.com")},
}

// ascii spells a name the way it appears in a mailbox.
var ascii = strings.NewReplacer(
	"ä", "a", "ö", "o", "ü", "u", "ß", "ss", "é", "e", "è", "e", "ê", "e", "î", "i", "ï", "i", "ô", "o", "ç", "c",
	"á", "a", "í", "i", "ó", "o", "ú", "u", "ñ", "n", "ą", "a", "ć", "c", "ę", "e", "ł", "l", "ń", "n", "ś", "s",
	"ź", "z", "ż", "z", "å", "a", "ş", "s", "ğ", "g", "ı", "i", " ", "", "-", "",
)
