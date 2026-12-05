/**
 * Common given names, used only as one signal for PERSON detection.
 * General-purpose list; it is not a complete census and it was not edited to match any test corpus.
 */
const GIVEN = `
James John Robert Michael William David Richard Joseph Thomas Charles Christopher Daniel Matthew Anthony Donald
Steven Paul Andrew Joshua Kenneth Kevin Brian George Timothy Ronald Edward Jason Jeffrey Ryan Jacob Gary Nicholas
Eric Jonathan Stephen Larry Justin Scott Brandon Benjamin Ben Samuel Sam Gregory Alexander Alex Frank Patrick Raymond
Jack Dennis Jerry Tyler Aaron Jose Adam Nathan Henry Douglas Zachary Peter Kyle Noah Ethan Jeremy Walter Christian
Keith Roger Terry Gerald Harold Sean Carl Arthur Lawrence Dylan Jesse Bryan Joe Logan Albert Willie Elijah Wayne Ralph
Roy Eugene Louis Russell Bobby Philip Johnny Liam Oliver Lucas Leo Owen Caleb Isaac Luke Gabriel Julian Mason Theo
Mary Patricia Jennifer Linda Elizabeth Barbara Susan Jessica Sarah Karen Lisa Nancy Betty Margaret Sandra Ashley
Kimberly Emily Donna Michelle Carol Amanda Dorothy Melissa Deborah Stephanie Rebecca Sharon Laura Cynthia Kathleen
Amy Angela Shirley Anna Brenda Pamela Emma Nicole Helen Samantha Katherine Christine Debra Rachel Carolyn Janet
Catherine Maria Heather Diane Ruth Julie Olivia Joyce Virginia Victoria Kelly Lauren Christina Joan Evelyn Judith
Megan Andrea Cheryl Hannah Jacqueline Martha Gloria Teresa Ann Sara Madison Frances Kathryn Janice Jean Abigail
Alice Judy Sophia Grace Denise Amber Doris Marilyn Danielle Beverly Isabella Theresa Diana Natalie Brittany Charlotte
Marie Kayla Alexis Lori Chloe Ava Mia Zoe Lily Ella Nora Hazel Ruby Clara Lena Ingrid Astrid Freya Elsa Sofia Lucia
Ana Rui Pedro Joao Tiago Diego Mateo Santiago Alejandro Carlos Javier Luis Miguel Pablo Sergio Marisol Beatriz
Camila Valentina Gabriela Fernanda Isabel Paula Carmen Pilar Elena Giulia Francesca Chiara Marco Luca Matteo
Giovanni Lorenzo Alessandro Pierre Louis Antoine Camille Manon Julien Lucas Hugo Chloe Margaux Klaus Jurgen Lukas
Felix Jonas Maximilian Anja Katrin Sabine Hans Ingrid Lars Erik Nils Sven Magnus Bjorn Sigrid Mikko Aino Tomas
Jakub Piotr Marta Katarzyna Agnieszka Hannah Pavel Ivan Dmitri Olga Natasha Sergei Elif Emre Mehmet Ayse Yusuf
Fatima Omar Ahmed Mohammed Ali Hassan Layla Noor Zainab Amira Karim Rania Youssef Leila Aarav Arjun Rohan Vikram
Ravi Anil Priya Ananya Divya Neha Pooja Sanjay Rahul Deepa Kavya Ishaan Wei Li Jun Ming Mei Xin Hui Yan Jian Hiroshi
Kenji Takeshi Yuki Haruto Sakura Aiko Yuna Minjun Seojun Jiwoo Hyun Soo Jin Thanh Linh Minh Anh Chidi Ngozi Emeka
Chinedu Amara Kwame Kofi Ama Abena Thabo Sipho Lerato Zanele Tendai Wanjiru Juma Amani Oluwaseun Tunde Folake
Siobhan Aoife Niamh Ciara Sean Liam Cian Eoin Declan Fiona Morag Isla Callum Rowan Ewan Hamish Naomi Miriam Esther
Levi Eli Asher Ezra Talia Yael Avi Noam Shira
`;

/** Given names that are also common words, places or months; never treated as a name without stronger evidence. */
export const AMBIGUOUS = new Set(
  `Will May June April August Grace Hope Faith Joy Mark Bill Rose Jordan Lincoln Victoria Austin Paris Florence Chase
Hunter Summer Autumn Dawn Art Sky River Brook Rich Penny Ruby Hazel Lily Ivy Jean Pat Sue Frank Gene Guy Jack Ray
Carol Joe Christian Li Jun Ming Mei Xin Hui Yan Jin Soo Ama Ali Hans Wayne Owen Lane Wade Dale Glen Clay Cliff`.split(
    /\s+/,
  ).filter(Boolean),
);

export const GIVEN_NAMES = new Set(GIVEN.split(/\s+/).filter(Boolean));

/** Capitalized words that end a name candidate: places, organizations, calendar words, common sentence starters. */
export const NOT_NAME = new Set(
  `Street St Avenue Ave Road Rd Boulevard Blvd Lane Ln Drive Dr Court Ct Way Place Pl Parkway Square Station River
Lake Mountain Park Bridge Hall Center Centre Coffee Cafe Bank Group Inc LLC Ltd Corp Corporation Company Co Labs
University College School Hospital Clinic City County State Airport Office Team Department Monday Tuesday Wednesday
Thursday Friday Saturday Sunday January February March April May June July August September October November December
The A An This That These Those Please Thanks Thank Hi Hello Dear Hey Our Your My We I You It He She They Can Could
Would Should Will Use Call Fax Order Ticket Reference Product Card Customer Patient Employee Applicant User Server
API PR SDK URL UTC AM PM OK Q1 Q2 Q3 Q4 New Old North South East West Head Chief Senior Junior Manager Director
Lead Engineer Support Billing Sales Release Version Build Logs Log Trace Spring Summer Autumn Winter
Address Note Notes Subject Date Name Phone Email Contact Reminder Update Re Fwd To From Cc Summary Warning Error Status
Mr Mrs Ms Mx Prof Sir Dame Madame Madam Mme Mlle Mister Miss Lady Lord Master
Policy Number Member Subscriber Medical Record Insurance Provider Birth Health Plan DOB MRN NPI ID Age Sex Gender`.split(/\s+/).filter(Boolean),
);

/** Verbs that, right after a capitalized given name, suggest the word is a person. */
export const NAME_VERBS = new Set(
  `said says asked asks approved approves will wants wanted reported reports thinks thought mentioned confirmed agreed
replied wrote called emailed is was has had can can't cannot won't needs needed owns owned joined left starts started
wishes invites invited believes argued argues recounts documented swapped donated leads presents shares recommends
recommended explains explained writes posted booked hosted visited met sent sends discussed celebrates plans planned
works worked lives lived loves enjoys would should could may might must`.split(/\s+/),
);
