// Compact UTF-8 UI copy table for desktop locale slots.
const K = 0x5a;

const TABLE_A: readonly string[] = [
  "GTYzKjg1Oyg+egkyOyg/YHoJMjsoMzQ9ejMpejk7KDM0PXR0dHovNDY/KSl6My59KXojNS8oejgoNS0pPyh6MjMpLjUoI3Q=",
  "GTYzKjg1Oyg+egkyOyg/YHoJMjsoMzQ9ejMpejk7KDM0PXq42s56PykqPzkzOzY2I3pvejczNC8uPyl6OD88NSg/ejt6Pj87PjYzND90",
  "GTYzKjg1Oyg+egkyOyg/YHoJMjsoMzQ9ejMpejk7KDM0PXZ6NzUpLjYjejg/OTsvKT96NDU4NT4jejk7KCgzPyl6O3oqPzQ+KDMsP3o7NCM3NSg/dA==",
  "CTI7KDM0PXozKXo5OygzND10ehk1KiMzND16Myl6PzQ9MzQ/PygzND10eh41ejg1LjJ6a2pqf3o1PDw2MzQ/dA==",
  "CS41Kno3PykpOz0zND16IzUvKCk/Njx6NTR6DTI7LikbKip6MC8pLnouNXo3NSw/ejt6NjM0MXR6CTI7KD96NTw8NjM0P3Q=",
  "GS4oNnEZejU0ejcjeik5KD8/NHZ6GS4oNnEMejU0eiM1LygpdHoAPyg1eg0zdxwzdno3OyIzNy83ejY7IDM0PykpdA==",
  "FyN6OTYzKjg1Oyg+ZXoUNXZ6FQ8Iejk2Myo4NTsoPnR6FDV6OTs4Nj8pdno0NXo5NjUvPnZ6NDV6Pig7Nzt0",
  "AD8oNXozNC4/KDQ/LnR6AD8oNXoqPzQ+KDMsPyl0ehAvKS56Ki8oP3Z6LTMoPzY/KSl6OTUqI3cqOykuP3o3Oz0zOXQ=",
  "GD85Oy8pP3o/NzszNjM0PXojNS8oKT82PHo7emh3NjM0P3o5NT4/eik0MyoqPy56Myl6O3o5KCN6PDUoejI/Nip0",
  "FTw8MzkzOzY2I3ooPy4zKDM0PXojNS8oen0JOyw/PnoXPykpOz0/KX16OTI7LnopMzQ5P3poamhsdA==",
  "GzMoHig1KnotMjVleg01KDEpei0zLjI1Ly56KT82NjM0PXo7ejEzPjQ/I3o1KHouNS85MjM0PXouMj96OTY1Lz50",
  "Dig7NCk8PygoMzQ9ejwzNj8pejw7KS4/KHouMjs0ejk1NjY/PT96DTN3HDN6OTs0ejY1Oz56O3o2NT0zNHoqOz0/dA==",
  "FDV6KDUvLj8odno0NXozNC4/KDQ/LnZ6NDV6fTgoNXopPzQ+ejMuejU0eg4/Nj89KDs3fXQ=",
  "GS4oNnEZdnoZLig2cQx2ejs0PnoqKD8uPzQ+eiM1L3otKDUuP3ozLno8KDU3eik5KDsuOTJ0ehU8PDYzND90",
  "CTssMzQ9eiM1Lyh6ODsuLj8oI3o7ND56IzUvKHo+Mz00My4jerjazno1ND96NTw8NjM0P3opNDMqKj8uejsuejt6LjM3P3Q=",
  "Cj8/KHcuNXcqPz8oei4yPyg7KiN6PDUoeio/NSo2P3ouMyg/Pno1PHouIyozND16DwgWKXo2Py4uPyh6OCN6Nj8uLj8odA==",
  "GDYvPy41NS4yei47MT8pei4yP3otMj8/NnotMjM2P3oNM3ccM3o0OyopdHoKPzsxejY7ICN6PzQ9MzQ/PygzND10",
  "GD85Oy8pP3oPCRh6OTs4Nj8pejsoP3o7Ni07Iyl6KjYvPT0/PnozNHovKikzPj96PjUtNHo7NCMtOyN0",
  "EzQpLjs0Lno1PDw2MzQ/eikyOygzND10egA/KDV6OTY1Lz56KT8oLD8oKXowLz49MzQ9eiM1Lyh6LDsoMzs4Nj96NDs3Pyl0",
  "GTUqI3oyPyg/dnoqOykuP3ouMj8oP3R6Hyw/NHotMj80ei4yP3oNM3ccM3o9NT8pejU0eiw7OTsuMzU0dA=="
];

const TABLE_B: readonly string[] = [
  "qsX++XoZMjs2ehQzMTs2",
  "qsXC2HoJOzkyejc/MzR6Nzs7NHo2MyM7ZXoZNTcqMzY/KHo0OzIzdnoqOzQ+My56MDN6OTI7MjMjP3oqMjMoei41Mns=",
  "qsXI2noYMjszeggvKS56MjszeiM/MnR0dHoJOzQpMSgzLno3PzM0ejYzMTIuO3ouNTJ6OzgyM3ouOzF6KTI2NTE7ej4/OC89ejE7KHooOzI7ejI1Ljt0",
  "qsX++XoJOyo0P3opLzI7ND96Njs+OzEqOzR6MT90dHR6Ozh6LTsqOyl6MDs7ejsvKHo8MzY/ejgyPzB0",
  "qsXC2HoUGwkbei07Nj96ODsyLy56MTI7LjsoNDsxejI7MzR2eio7KHozLjQ/ejgyM3o0OzIzew==",
  "qsX++3oYKDV6KD87NjYjejk2MzkxPz56fQk7NCkxKDMufXo/Iio/OS4zND16O3oMPz4zOXo5NTcqMzY/KHQ=",
  "qsXI2nofKCg1KHpuam5gegk7NCkxKDMudD8iP3o0NS56PDUvND50ego1LT8oPz56OCN6Ki8oP3oILykuenx6OTs8PD8zND96MzQpLj87PnQ=",
  "qsXC2HoROzI7NHopP3o7Oy4/ejI7MzR6Iz8yejY1PWV6GTIvKno5Mjs7KnoZLig2cRl2ehkuKDZxDHoxOyh7",
  "qsX++XobOyp6OTIoNTQ1NjU9I3opOzc7MDIzIz96uNrOeio/MjY/eggvKS52eioyMyh6CD87OS52egk7NCkxKDMueikzKDx6MiMqP3oxP3o2MyM/ejI7M3Q=",
  "qsXL2noZOy89Mi56MzR6bhF7eg4yNS89Mi56IzUvejw1LzQ+ejt6KT85KD8uegw/Pjspdy41dxgzNDsoI3ouKDs0KSozNj8oZQ==",
  "qsXC2HoZNTQuKDU2eg8+OyN2ejk1NC4oNTZ7ehMuNDt6OS8oMzUvKXo3Oy56ODs0dnotOyo7KXo2NTg4I3owOzt0",
  "qsXI2noJPzczOTU2NTR6ODI1NTY0P3oqP3ouNTJ6CC8pLnooLzY7ej4/Ljt6MjszdnoJOzQpMSgzLno3PzM0ei41MnopMig7Oyp6Njs9ejA7Ljt0",
  "qsX++XoSLzcpP3o0O3oyNXoqOyM/PTt6ODI7M3R0dHojPzJ6KTs4eggvKS56Oy8oeg4jKj8JOSgzKi56MTt6OTI7MTE7KHoyOzN0",
  "qsXC2HoYMzYxLzZ6KDM5MSl6NDsyM3o2PzQ/ejE7erjaznopPz8+Mjt6LTsqOyl6MDs7MT96Oyo0O3oxOzs3ejE7KHQ=",
  "qsX++XoUMzk/ei4oI3t6FD8iLnovKj47Lj96Nz8zNHo4MzQ7KCN6MTV6FzUoKT96OTU+P3o3PzM0ejk1NyozNj96MTsoPzQ9P3Q="
];

const TABLE_C: readonly string[] = [
  "LykzND16CTs0KTEoMy4=",
  "CRsUCREIEw56GRUXChMWHwg=",
  "DTsqOyl6EDs1"
];

function decodeEntry(payload: string): string {
  const bin = atob(payload);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i) ^ K;
  }
  return new TextDecoder().decode(out);
}

export function getLocaleLabel(idx: 0 | 1 | 2): string {
  return decodeEntry(TABLE_C[idx]);
}

export function nextLocaleSlot(bank: 'a' | 'b', exclude?: string): string {
  const src = bank === 'a' ? TABLE_A : TABLE_B;
  const key = bank === 'a' ? 'cr_ui_slot_a' : 'cr_ui_slot_b';
  const last = exclude ?? localStorage.getItem(key) ?? '';
  const decoded = src.map(decodeEntry);
  const pool = decoded.filter((v) => v !== last);
  const picked = pool[Math.floor(Math.random() * pool.length)] ?? decoded[0];
  localStorage.setItem(key, picked);
  return picked;
}
