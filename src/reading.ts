import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** Relevant sections were read from the Master Catalog copies before these
 * notes were written. DOI and official metadata were verified on 13 December 2026. */
export const READING_DATA = {
  papers: {
    des: {
      url: 'https://csrc.nist.gov/pubs/fips/46-3/final',
      cite: 'National Institute of Standards and Technology, “Data Encryption Standard (DES),” Federal Information Processing Standards Publication 46-3, 1999',
      short: 'FIPS 46-3 (1999)',
      library: 'CL18891',
      checkedUtc: '2026-12-13',
    },
    exhaustive: {
      doi: '10.1109/c-m.1977.217750',
      cite: 'W. Diffie and M.E. Hellman, “Special Feature Exhaustive Cryptanalysis of the NBS Data Encryption Standard,” Computer, vol. 10, no. 6, 1977, pp. 74–84',
      short: 'Diffie and Hellman (1977)',
      library: 'CL18214',
      checkedUtc: '2026-12-13',
    },
    sweet32: {
      url: 'https://eprint.iacr.org/2016/798',
      cite: 'Karthikeyan Bhargavan and Gaëtan Leurent, “On the Practical (In-)Security of 64-bit Block Ciphers: Collision Attacks on HTTP over TLS and OpenVPN,” IACR Cryptology ePrint Archive, Report 2016/798, 2016',
      short: 'Bhargavan and Leurent (2016)',
      library: 'EP2016-0798',
      checkedUtc: '2026-12-13',
    },
    lubyRackoff: {
      doi: '10.1137/0217022',
      cite: 'Michael Luby and Charles Rackoff, “How to Construct Pseudorandom Permutations from Pseudorandom Functions,” SIAM Journal on Computing, vol. 17, no. 2, 1988, pp. 373–386',
      short: 'Luby and Rackoff (1988)',
      library: 'CL19015',
      checkedUtc: '2026-12-13',
    },
  },
  exhibits: {
    round: [
      { paper: 'des', why: 'Use the standard’s initial permutation, round, key-schedule and final-permutation tables to audit the stepped DES trace.' },
    ],
    circuit: [
      { paper: 'des', why: 'The encryption and decryption definitions show the same Feistel circuit consuming the round keys in opposite order.' },
    ],
    mitm: [
      { paper: 'exhaustive', why: 'The double-encryption discussion gives the meet-in-the-middle work estimate and explains why additional known pairs sieve false candidates.' },
    ],
    sweet32: [
      { paper: 'sweet32', why: 'The attack sections state the traffic, collision and known-plaintext conditions needed to turn a block repeat into plaintext recovery.' },
    ],
    rounds: [
      { paper: 'lubyRackoff', why: 'The theorem separates the three-round pseudorandom-permutation result from the four-round strong result under independent pseudorandom round functions.' },
    ],
    challenge: [
      { paper: 'exhaustive', why: 'The reduced-keyspace exercise implements the paper’s forward table and backward lookup, then checks a second known pair.' },
    ],
  },
  labels: {
    round: 'One Round',
    circuit: 'Same Circuit Both Ways',
    mitm: '2DES Meet-in-the-Middle',
    sweet32: 'Sweet32',
    rounds: 'How Many Rounds?',
    challenge: 'Challenge',
  },
} as const satisfies ReadingData;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA, {
    exhibitOrder: ['round', 'circuit', 'mitm', 'sweet32', 'rounds', 'challenge'],
  });
}
