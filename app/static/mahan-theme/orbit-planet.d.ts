export type OrbitPlace = { x?: number; y?: number; size?: number };
/** Draws the turning Mahan-Orbit planet on the canvas; returns a function that stops it. */
export function mountOrbitPlanet(canvas: HTMLCanvasElement, opts?: OrbitPlace | ((w: number, h: number) => OrbitPlace)): () => void;
